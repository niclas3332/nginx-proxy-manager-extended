package certs

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/challenge"
	"github.com/go-acme/lego/v4/challenge/dns01"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/providers/dns"
	"github.com/go-acme/lego/v4/providers/http/webroot"
	"github.com/go-acme/lego/v4/registration"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/certs/dnscatalog"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

// IssueRequest describes one certificate order. Provider and Values are only used for the dns challenge.
type IssueRequest struct {
	Domains   []string
	Email     string
	Staging   bool
	KeyType   string
	Challenge string
	Provider  string
	Values    map[string]string
}

// Issued is the result of a successful order. CertPEM is the full chain (leaf first).
type Issued struct {
	CertPEM, KeyPEM     string
	NotBefore, NotAfter time.Time
}

// Issuer obtains certificates from an ACME CA.
type Issuer interface {
	Issue(ctx context.Context, req IssueRequest) (Issued, error)
}

// AccountStore loads and saves ACME accounts. GetAccount returns hosts.ErrNotFound if there is none.
type AccountStore interface {
	GetAccount(ctx context.Context, caURL, email string) (Account, error)
	SaveAccount(ctx context.Context, a *Account) error
}

// LegoIssuer issues certificates with lego.
type LegoIssuer struct {
	Accounts   AccountStore
	Webroot    string       // HTTP-01 webroot
	CAURL      string       // "" = Let's Encrypt production, or staging if req.Staging
	HTTPClient *http.Client // nil = lego default; tests inject the Pebble CA
}

// acmeSem (capacity 1) serialises all ACME work. lego reads DNS credentials from the process
// environment, so the environment may only be set while it is held. A channel instead of a mutex
// lets a waiting caller give up when its context ends.
var acmeSem = make(chan struct{}, 1)

func acquire(ctx context.Context) error {
	select {
	case acmeSem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func release() { <-acmeSem }

var keyTypes = map[string]certcrypto.KeyType{
	"ec256":   certcrypto.EC256,
	"ec384":   certcrypto.EC384,
	"rsa2048": certcrypto.RSA2048,
	"rsa4096": certcrypto.RSA4096,
}

// checkValues rejects unknown providers and value names the catalog does not list for the provider.
func checkValues(provider string, values map[string]string) error {
	p, ok := dnscatalog.Get(provider)
	if !ok {
		return fmt.Errorf("unknown dns provider %q", provider)
	}
	for name := range values {
		if !p.HasField(name) {
			return fmt.Errorf("dns provider %q has no setting %q", provider, name)
		}
	}
	return nil
}

// setEnv sets the values and returns the function that restores the previous state of exactly those
// names (the old value, or unset). The caller holds acmeSem and has run checkValues.
func setEnv(values map[string]string) (restore func(), err error) {
	type old struct {
		name, value string
		had         bool
	}
	var olds []old
	restore = func() {
		for _, o := range olds {
			if o.had {
				_ = os.Setenv(o.name, o.value)
			} else {
				_ = os.Unsetenv(o.name)
			}
		}
	}
	for name, v := range values {
		prev, had := os.LookupEnv(name)
		olds = append(olds, old{name, prev, had})
		if err := os.Setenv(name, v); err != nil {
			restore()
			return func() {}, fmt.Errorf("set dns setting %q: %w", name, err)
		}
	}
	return restore, nil
}

// ErrDNSProvider matches an order or test error that came from the DNS provider itself: the provider could not be
// constructed from the values, or creating or removing the TXT record failed. Errors of the CA, CAA or the propagation
// wait do not match it.
var ErrDNSProvider = errors.New("dns provider failed")

// errACMELock wraps the context error when a DNS test gave up waiting for the ACME lock.
var errACMELock = errors.New("waiting for the ACME lock")

// errDNSTestTimeout is returned when the provider did not answer within dnsTestTimeout.
var errDNSTestTimeout = errors.New("the DNS provider did not answer within 60 seconds")

// dnsTestTimeout bounds the record API calls of a DNS test (Present and CleanUp; nothing waits for propagation).
const dnsTestTimeout = 60 * time.Second

// providerError marks err as coming from the DNS provider (ErrDNSProvider); its text is err's text.
type providerError struct{ err error }

func (e providerError) Error() string        { return e.err.Error() }
func (e providerError) Unwrap() error        { return e.err }
func (e providerError) Is(target error) bool { return target == ErrDNSProvider }

// TestDNSProvider creates the TXT record _acme-challenge.<domain> with the provider (lego Present) and removes it
// again (CleanUp), with the values in the environment and the ACME lock held, like an order. The wait for the lock
// ends after lockWait or with ctx (the error then wraps errACMELock and the ctx error); the provider calls get
// dnsTestTimeout and end early only with ctx. When ctx ends or the timeout passes during the calls, the lock and the
// environment stay held until the calls return. An error of the provider matches ErrDNSProvider.
func TestDNSProvider(ctx context.Context, lockWait time.Duration, provider string, values map[string]string, domain string) error {
	if err := checkValues(provider, values); err != nil {
		return providerError{err}
	}
	lctx, cancel := context.WithTimeout(ctx, lockWait)
	err := acquire(lctx)
	cancel()
	if err != nil {
		return fmt.Errorf("%w: %w", errACMELock, err)
	}
	done := make(chan error, 1)
	go func() {
		defer release()
		unset, err := setEnv(values)
		if err != nil {
			done <- err
			return
		}
		defer unset()
		p, err := dns.NewDNSChallengeProviderByName(provider)
		if err != nil {
			done <- providerError{err}
			return
		}
		token := rand.Text()
		keyAuth := token + ".npme-dns-test"
		if err := p.Present(domain, token, keyAuth); err != nil {
			done <- providerError{fmt.Errorf("create the TXT record: %w", err)}
			return
		}
		if err := p.CleanUp(domain, token, keyAuth); err != nil {
			done <- providerError{fmt.Errorf("remove the TXT record: %w", err)}
			return
		}
		done <- nil
	}()
	t := time.NewTimer(dnsTestTimeout)
	defer t.Stop()
	select {
	case err := <-done:
		return err
	case <-t.C:
		return providerError{errDNSTestTimeout}
	case <-ctx.Done():
		return ctx.Err()
	}
}

// recorder wraps the DNS provider of an order and keeps the first error of Present or CleanUp, so a failed order
// can tell a provider failure from one of the CA. It keeps the provider's Timeout (lego's defaults otherwise).
type recorder struct {
	p   challenge.Provider
	mu  sync.Mutex
	err error
}

func (r *recorder) keep(err error) error {
	if err != nil {
		r.mu.Lock()
		if r.err == nil {
			r.err = err
		}
		r.mu.Unlock()
	}
	return err
}

func (r *recorder) Present(domain, token, keyAuth string) error {
	return r.keep(r.p.Present(domain, token, keyAuth))
}

func (r *recorder) CleanUp(domain, token, keyAuth string) error {
	return r.keep(r.p.CleanUp(domain, token, keyAuth))
}

func (r *recorder) Timeout() (timeout, interval time.Duration) {
	if t, ok := r.p.(challenge.ProviderTimeout); ok {
		return t.Timeout()
	}
	return dns01.DefaultPropagationTimeout, dns01.DefaultPollingInterval
}

func (r *recorder) failed() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.err != nil
}

// seqRecorder is a recorder for a provider that solves its challenges one after another (lego's sequential).
type seqRecorder struct{ *recorder }

func (r seqRecorder) Sequential() time.Duration {
	return r.p.(interface{ Sequential() time.Duration }).Sequential()
}

// record wraps p; the recorder reports the errors.
func record(p challenge.Provider) (challenge.Provider, *recorder) {
	r := &recorder{p: p}
	if _, ok := p.(interface{ Sequential() time.Duration }); ok {
		return seqRecorder{r}, r
	}
	return r, r
}

// CheckDNSProvider only constructs the lego provider from the values and discards it. It waits for
// the ACME lock until ctx ends.
func CheckDNSProvider(ctx context.Context, provider string, values map[string]string) error {
	if err := checkValues(provider, values); err != nil {
		return err
	}
	if err := acquire(ctx); err != nil {
		return err
	}
	defer release()
	unset, err := setEnv(values)
	if err != nil {
		return err
	}
	defer unset()
	if _, err := dns.NewDNSChallengeProviderByName(provider); err != nil {
		return err
	}
	return nil
}

type acmeUser struct {
	email string
	reg   *registration.Resource
	key   crypto.PrivateKey
}

func (u *acmeUser) GetEmail() string                        { return u.email }
func (u *acmeUser) GetRegistration() *registration.Resource { return u.reg }
func (u *acmeUser) GetPrivateKey() crypto.PrivateKey        { return u.key }

func (l *LegoIssuer) caURL(staging bool) string {
	switch {
	case l.CAURL != "":
		return l.CAURL
	case staging:
		return lego.LEDirectoryStaging
	}
	return lego.LEDirectoryProduction
}

// Issue obtains a certificate. lego's Obtain takes no context and cannot be cancelled once started;
// ctx ends the wait for the ACME lock and is checked before Obtain. A newly registered account is
// saved even if ctx ends meanwhile, so it is not lost.
func (l *LegoIssuer) Issue(ctx context.Context, req IssueRequest) (Issued, error) {
	kt, ok := keyTypes[req.KeyType]
	if !ok {
		return Issued{}, fmt.Errorf("unknown key type %q", req.KeyType)
	}
	if req.Challenge != ChallengeHTTP && req.Challenge != ChallengeDNS {
		return Issued{}, fmt.Errorf("unknown challenge %q", req.Challenge)
	}
	if req.Challenge == ChallengeDNS {
		if err := checkValues(req.Provider, req.Values); err != nil {
			return Issued{}, err
		}
	}

	if err := acquire(ctx); err != nil {
		return Issued{}, err
	}
	defer release()
	if req.Challenge == ChallengeDNS {
		unset, err := setEnv(req.Values)
		if err != nil {
			return Issued{}, err
		}
		defer unset()
	}

	caURL := l.caURL(req.Staging)
	user, err := l.account(ctx, caURL, req.Email)
	if err != nil {
		return Issued{}, err
	}

	cfg := lego.NewConfig(user)
	cfg.CADirURL = caURL
	cfg.Certificate.KeyType = kt
	if l.HTTPClient != nil {
		cfg.HTTPClient = l.HTTPClient
	}
	client, err := lego.NewClient(cfg)
	if err != nil {
		return Issued{}, fmt.Errorf("acme client: %w", err)
	}

	var rec *recorder
	if req.Challenge == ChallengeDNS {
		p, err := dns.NewDNSChallengeProviderByName(req.Provider)
		if err != nil {
			return Issued{}, providerError{fmt.Errorf("dns provider: %w", err)}
		}
		var wrapped challenge.Provider
		wrapped, rec = record(p)
		if err := client.Challenge.SetDNS01Provider(wrapped); err != nil {
			return Issued{}, err
		}
	} else {
		p, err := webroot.NewHTTPProvider(l.Webroot)
		if err != nil {
			return Issued{}, fmt.Errorf("http challenge: %w", err)
		}
		if err := client.Challenge.SetHTTP01Provider(p); err != nil {
			return Issued{}, err
		}
	}

	if user.reg == nil {
		reg, err := client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
		if err != nil {
			return Issued{}, fmt.Errorf("register acme account: %w", err)
		}
		user.reg = reg
		if err := l.saveAccount(context.WithoutCancel(ctx), caURL, user); err != nil {
			return Issued{}, err
		}
	}

	if err := ctx.Err(); err != nil {
		return Issued{}, err
	}
	res, err := client.Certificate.Obtain(certificate.ObtainRequest{Domains: req.Domains, Bundle: true})
	if err != nil {
		if rec != nil && rec.failed() {
			return Issued{}, providerError{fmt.Errorf("obtain certificate: %w", err)}
		}
		return Issued{}, fmt.Errorf("obtain certificate: %w", err)
	}
	leaf, err := certcrypto.ParsePEMCertificate(res.Certificate)
	if err != nil {
		return Issued{}, fmt.Errorf("parse issued certificate: %w", err)
	}
	return Issued{
		CertPEM:   string(res.Certificate),
		KeyPEM:    string(res.PrivateKey),
		NotBefore: leaf.NotBefore.UTC(),
		NotAfter:  leaf.NotAfter.UTC(),
	}, nil
}

// account loads the stored account, or returns a user with a fresh key and no registration.
func (l *LegoIssuer) account(ctx context.Context, caURL, email string) (*acmeUser, error) {
	a, err := l.Accounts.GetAccount(ctx, caURL, email)
	if errors.Is(err, hosts.ErrNotFound) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		return &acmeUser{email: email, key: key}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("load acme account: %w", err)
	}
	key, err := certcrypto.ParsePEMPrivateKey([]byte(a.KeyPEM))
	if err != nil {
		return nil, fmt.Errorf("parse acme account key: %w", err)
	}
	u := &acmeUser{email: email, key: key}
	if len(a.Registration) > 0 {
		var reg registration.Resource
		if err := json.Unmarshal(a.Registration, &reg); err != nil {
			return nil, fmt.Errorf("parse acme registration: %w", err)
		}
		if reg.URI != "" {
			u.reg = &reg
		}
	}
	return u, nil
}

func (l *LegoIssuer) saveAccount(ctx context.Context, caURL string, u *acmeUser) error {
	reg, err := json.Marshal(u.reg)
	if err != nil {
		return err
	}
	ecKey, ok := u.key.(*ecdsa.PrivateKey)
	if !ok {
		return errors.New("acme account key is not an EC key")
	}
	a := Account{CAURL: caURL, Email: u.email, KeyPEM: string(certcrypto.PEMEncode(ecKey)), Registration: reg}
	if err := l.Accounts.SaveAccount(ctx, &a); err != nil {
		return fmt.Errorf("save acme account: %w", err)
	}
	return nil
}
