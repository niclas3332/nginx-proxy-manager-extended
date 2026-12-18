package sso

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
)

const (
	httpTimeout  = 10 * time.Second
	maxBodyBytes = 1 << 20 // 1 MiB per IdP response
)

// errTooLarge is returned by a response body that is longer than maxBodyBytes.
var errTooLarge = errors.New("sso: response too large")

// newHTTPClient returns the client for the IdP (Ruling 6): env proxies honoured, system CAs, 10 s timeout, redirects
// not followed, response bodies capped at 1 MiB.
func newHTTPClient() *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = http.ProxyFromEnvironment
	return &http.Client{
		Transport:     capTransport{next: tr},
		Timeout:       httpTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// capTransport limits response bodies and records the HTTP status of the last answer in the request context
// (statusRecorder), so errors can name the status without the body text.
type capTransport struct{ next http.RoundTripper }

func (t capTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := t.next.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	if rec, ok := r.Context().Value(statusKey{}).(*statusRecorder); ok {
		rec.status = resp.StatusCode
	}
	resp.Body = &capBody{r: resp.Body, left: maxBodyBytes}
	return resp, nil
}

// capBody returns errTooLarge once more than maxBodyBytes were read.
type capBody struct {
	r    io.ReadCloser
	left int64
}

func (b *capBody) Read(p []byte) (int, error) {
	if b.left < 0 {
		return 0, errTooLarge
	}
	if int64(len(p)) > b.left+1 {
		p = p[:b.left+1]
	}
	n, err := b.r.Read(p)
	b.left -= int64(n)
	if b.left < 0 {
		return n, errTooLarge
	}
	return n, err
}

func (b *capBody) Close() error { return b.r.Close() }

type statusKey struct{}

// statusRecorder holds the status of the last IdP answer of one call.
type statusRecorder struct{ status int }

// clientContext returns ctx with the IdP client for go-oidc and x/oauth2 and a status recorder.
func (s *Service) clientContext(ctx context.Context) (context.Context, *statusRecorder) {
	rec := &statusRecorder{}
	return oidc.ClientContext(context.WithValue(ctx, statusKey{}, rec), s.client), rec
}

// errorClass names the kind of an outbound failure without any text of the IdP: timeout, TLS error, HTTP status,
// issuer mismatch, connection failed, response too large or invalid document.
func errorClass(err error, rec *statusRecorder) string {
	var mismatch *oidc.IssuerMismatchError
	var netErr net.Error
	var certErr *tls.CertificateVerificationError
	var unknownAuth x509.UnknownAuthorityError
	var hostErr x509.HostnameError
	var invalidCert x509.CertificateInvalidError
	var recordErr tls.RecordHeaderError
	var opErr *net.OpError
	switch {
	case errors.As(err, &mismatch):
		return "issuer mismatch"
	case errors.Is(err, errTooLarge):
		return "response too large"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		return "timeout"
	case errors.As(err, &certErr), errors.As(err, &unknownAuth), errors.As(err, &hostErr),
		errors.As(err, &invalidCert), errors.As(err, &recordErr):
		return "TLS error"
	case rec != nil && rec.status != 0 && rec.status != http.StatusOK:
		return "HTTP " + strconv.Itoa(rec.status)
	case errors.As(err, &opErr):
		return "connection failed"
	}
	return "invalid document"
}
