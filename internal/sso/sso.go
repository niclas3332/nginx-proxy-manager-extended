// Package sso is the OpenID Connect relying party: provider config with a sealed client secret, a discovery cache,
// in-memory login and link flows (state + nonce + PKCE S256, bound to a flow cookie) and the identity links
// (issuer, subject) of the admin account.
package sso

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

// Errors carry no text of the IdP. ErrProvider and ErrDiscovery wrap an error class ("timeout", "HTTP 404", …).
var (
	// ErrUnavailable: OIDC is off or not configured.
	ErrUnavailable = errors.New("sso: single sign-on is not available")
	// ErrStateInvalid: unknown, expired or replayed flow, missing or foreign flow cookie, wrong nonce or issuer.
	ErrStateInvalid = errors.New("sso: sign-in state invalid")
	// ErrProvider: the IdP answered with an error, could not be reached, or sent an ID token that does not verify.
	ErrProvider = errors.New("sso: identity provider error")
	// ErrNotLinked: no link for this identity (or link ID).
	ErrNotLinked = errors.New("sso: identity not linked")
	// ErrDiscovery: the discovery document of the issuer could not be loaded or does not match.
	ErrDiscovery = errors.New("sso: discovery failed")
	// ErrTooManyFlows: the address already has 8 open sign-in flows.
	ErrTooManyFlows = errors.New("sso: too many open sign-in flows")
	// ErrOIDCOnlyNotLinked: OIDC-only sign-in needs OIDC on and an identity linked at the issuer.
	ErrOIDCOnlyNotLinked = errors.New("sso: OIDC-only sign-in needs a linked identity")
	// ErrLastLink: the last link of the issuer cannot be deleted while OIDC-only sign-in is on.
	ErrLastLink = errors.New("sso: last linked identity while OIDC-only sign-in is on")
	// ErrGroupMissing: the identity has none of the required groups.
	ErrGroupMissing = errors.New("sso: identity has none of the required groups")
)

const (
	providerTTL = time.Hour
	// failedTTL: a failed discovery is answered from memory for this long, so unauthenticated sign-in starts do not
	// each send a request to a provider that is down.
	failedTTL = 30 * time.Second
)

// Options configure a Service.
type Options struct {
	Store *store.Store
	Box   *secretbox.Box
	// Client is the HTTP client for the IdP; nil = the default of Ruling 6 (10 s, no redirects, 1 MiB bodies).
	Client *http.Client
	Now    func() time.Time
	Log    *slog.Logger
}

// Service is the OIDC relying party.
type Service struct {
	st     *store.Store
	box    *secretbox.Box
	client *http.Client
	now    func() time.Time
	log    *slog.Logger

	mu       sync.Mutex
	provider *oidc.Provider // cached discovery + key set of provIssuer
	provAt   time.Time
	provIss  string
	failErr  error // last failed discovery of failIss, at failAt
	failIss  string
	failAt   time.Time
	flows    map[string]*flow    // by state
	pending  map[string]*pending // TOTP step after a login, by cookie
}

// New returns the service.
func New(o Options) *Service {
	if o.Client == nil {
		o.Client = newHTTPClient()
	} else { // tests: keep the transport (TLS config of the test server), apply the same limits
		c := *o.Client
		tr := c.Transport
		if tr == nil {
			tr = http.DefaultTransport
		}
		c.Transport = capTransport{next: tr}
		c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		if c.Timeout == 0 {
			c.Timeout = httpTimeout
		}
		o.Client = &c
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	return &Service{st: o.Store, box: o.Box, client: o.Client, now: o.Now, log: o.Log,
		flows: map[string]*flow{}, pending: map[string]*pending{}}
}

// providerFor returns the cached provider of issuer or runs discovery (10 s). Errors wrap ErrDiscovery with the class.
func (s *Service) providerFor(ctx context.Context, issuer string) (*oidc.Provider, error) {
	s.mu.Lock()
	if s.provider != nil && s.provIss == issuer && s.now().Sub(s.provAt) < providerTTL {
		p := s.provider
		s.mu.Unlock()
		return p, nil
	}
	if s.failErr != nil && s.failIss == issuer && s.now().Sub(s.failAt) < failedTTL {
		err := s.failErr
		s.mu.Unlock()
		return nil, err
	}
	s.mu.Unlock()
	p, err := s.discover(ctx, issuer)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		if ctx.Err() == nil { // a cancelled request says nothing about the provider
			s.failErr, s.failIss, s.failAt = err, issuer, s.now()
		}
		return nil, err
	}
	s.provider, s.provIss, s.provAt = p, issuer, s.now()
	s.failErr = nil
	return p, nil
}

// discover runs OIDC discovery without the cache.
func (s *Service) discover(ctx context.Context, issuer string) (*oidc.Provider, error) {
	ctx, cancel := context.WithTimeout(ctx, httpTimeout)
	defer cancel()
	cctx, rec := s.clientContext(ctx)
	p, err := oidc.NewProvider(cctx, issuer)
	if err != nil {
		class := errorClass(err, rec)
		s.log.Debug("oidc discovery failed", "class", class)
		return nil, fmt.Errorf("%w: %s", ErrDiscovery, class)
	}
	return p, nil
}

// dropProvider forgets the cached provider (config changed).
func (s *Service) dropProvider() {
	s.mu.Lock()
	s.provider, s.provIss = nil, ""
	s.failErr, s.failIss = nil, ""
	s.mu.Unlock()
}
