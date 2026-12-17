package notify

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
)

// Message is what every sender gets. Body is plain text: message, "Hosts: a, b" and "Open: <url>" lines, at most
// 4000 runes.
type Message struct {
	EventType events.Type
	Severity  events.Severity
	// Tag = type + ":" + short hash of the key (Web Push and ntfy grouping)
	Title, Body, URL, Path, Tag string
	Data                        TemplateData
}

// SendError is the only error text that leaves a sender: no URLs, no response bodies of admin-configured hosts.
type SendError struct {
	Text      string // "HTTP 404", "timeout", "connection failed", "TLS error", "redirect not followed", or a provider description
	Permanent bool   // 4xx except 408/429, invalid config
}

func (e *SendError) Error() string { return e.Text }

type sendFunc func(ctx context.Context, env *sendEnv, ch Channel, m Message) error

type sendEnv struct {
	HTTP *http.Client
	Now  func() time.Time
	push *pushEnv // Web Push: VAPID keys, contact and subscriptions
}

// senders maps a channel type to its sender. smtp.go and webpush.go add theirs with func init().
var senders = map[string]sendFunc{
	"webhook":  sendWebhook,
	"ntfy":     sendNtfy,
	"gotify":   sendGotify,
	"telegram": sendTelegram,
	"pushover": sendPushover,
}

const (
	maxRequestBody  = 64 << 10
	maxResponseHead = 4 << 10
)

var errRedirect = errors.New("redirect not followed")

func newHTTPClient() *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.ResponseHeaderTimeout = 10 * time.Second
	tr.MaxResponseHeaderBytes = 64 << 10
	tr.Proxy = http.ProxyFromEnvironment
	return &http.Client{
		Timeout:   15 * time.Second,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errRedirect
		},
	}
}

// postBody POSTs body (at most 64 KiB) and returns the status and at most 4 KiB of the response (the rest is
// drained up to 4 KiB and dropped). Errors are *SendError without URLs.
func postBody(ctx context.Context, c *http.Client, target, contentType string, body []byte, hdr http.Header) (int, []byte, error) {
	if len(body) > maxRequestBody {
		return 0, nil, &SendError{Text: "message too large", Permanent: true}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, strings.NewReader(string(body)))
	if err != nil {
		return 0, nil, &SendError{Text: "invalid URL", Permanent: true}
	}
	for k, vs := range hdr {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("User-Agent", "npme")
	resp, err := c.Do(req)
	if err != nil {
		return 0, nil, transportError(err)
	}
	defer resp.Body.Close()
	head, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseHead))
	io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseHead))
	return resp.StatusCode, head, nil
}

func transportError(err error) *SendError {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	if errors.Is(err, errRedirect) {
		return &SendError{Text: "redirect not followed"}
	}
	var ne net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
		return &SendError{Text: "timeout"}
	}
	var (
		rh  tls.RecordHeaderError
		ca  x509.UnknownAuthorityError
		hn  x509.HostnameError
		ci  x509.CertificateInvalidError
		cv  *tls.CertificateVerificationError
		alt tls.AlertError
	)
	if errors.As(err, &rh) || errors.As(err, &ca) || errors.As(err, &hn) || errors.As(err, &ci) ||
		errors.As(err, &cv) || errors.As(err, &alt) {
		return &SendError{Text: "TLS error"}
	}
	return &SendError{Text: "connection failed"}
}

// statusError maps a non-2xx status to a SendError (nil for 2xx).
func statusError(status int) error {
	if status >= 200 && status < 300 {
		return nil
	}
	return &SendError{Text: "HTTP " + strconv.Itoa(status), Permanent: status >= 400 && status < 500 && status != 408 && status != 429}
}
