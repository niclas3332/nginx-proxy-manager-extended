// Package crowdsec is a CrowdSec bouncer: it pulls ban decisions from a CrowdSec Local API (LAPI) and blocks the
// addresses through marker files that nginx checks (P16b Rulings 24–27).
package crowdsec

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	requestTimeout = 60 * time.Second
	maxStreamBytes = 64 << 20 // a full startup answer of a big community list stays far below this
	maxCheckBytes  = 1 << 20
	checkIP        = "192.0.2.1" // TEST-NET-1: never a real decision, small answer
)

// Decision is one LAPI decision as the stream returns it. Scope and Type vary in case ("Ip", "ip", "Range").
type Decision struct {
	ID       int64  `json:"id"`
	Origin   string `json:"origin"`
	Scenario string `json:"scenario"`
	Scope    string `json:"scope"`
	Type     string `json:"type"`
	Value    string `json:"value"`
	Duration string `json:"duration"`
}

// Stream is one answer of /v1/decisions/stream: decisions to add and decisions to remove.
type Stream struct {
	New, Deleted []Decision
}

// Client calls the bouncer API of a LAPI. Key is the bouncer key (header X-Api-Key); it never appears in an error.
// Origins empty = all origins. HTTP nil = a client without redirects, without environment proxies (the LAPI runs
// next to npme), with system CAs and a 60 s timeout.
type Client struct {
	BaseURL, Key, Version string
	Origins               []string
	HTTP                  *http.Client
}

// ErrKeyRejected is the error of a 401 or 403 answer: the LAPI does not accept the bouncer key.
var ErrKeyRejected = errors.New("bouncer key rejected")

// classError is an error with a fixed text; it never carries the URL, the key or response text.
type classError string

func (e classError) Error() string { return string(e) }

var (
	errRedirect = classError("redirect not followed")
	errTooLarge = classError("response too large")
	errInvalid  = classError("invalid response")
	errTimeout  = classError("timeout")
	errTLS      = classError("TLS error")
	errConnect  = classError("connection failed")
)

// ErrorClass returns the fixed class of an error of a LAPI call: timeout, connection failed, TLS error, redirect
// not followed, HTTP <status>, invalid response, bouncer key rejected, machine credentials rejected or response too
// large. nil gives "".
func ErrorClass(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, ErrKeyRejected) {
		return ErrKeyRejected.Error()
	}
	var ce classError
	if errors.As(err, &ce) {
		return string(ce)
	}
	var se *statusError
	if errors.As(err, &se) {
		return se.Error()
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return string(errTimeout)
	}
	return string(errConnect)
}

// NewHTTPClient returns the default HTTP client of the bouncer (see Client).
func NewHTTPClient() *http.Client {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = nil
	return &http.Client{
		Transport:     t,
		Timeout:       requestTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func (c *Client) httpClient() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return NewHTTPClient()
}

// Stream calls GET /v1/decisions/stream (startup = the full current state, else the changes since the last call) for
// the scopes ip and range. The answer is decoded while it is read and may be at most 64 MiB.
func (c *Client) Stream(ctx context.Context, startup bool) (Stream, error) {
	q := "startup=" + strconv.FormatBool(startup) + "&scopes=ip,range"
	if len(c.Origins) > 0 {
		parts := make([]string, len(c.Origins))
		for i, o := range c.Origins {
			parts[i] = url.QueryEscape(o)
		}
		q += "&origins=" + strings.Join(parts, ",")
	}
	var out Stream
	err := c.get(ctx, "/v1/decisions/stream?"+q, maxStreamBytes, func(dec *json.Decoder) error {
		return decodeStream(dec, &out, startup)
	})
	if err != nil {
		return Stream{}, err
	}
	return out, nil
}

// Check calls GET /v1/decisions?ip=192.0.2.1: a cheap request that proves the URL and the key work.
func (c *Client) Check(ctx context.Context) error {
	return c.get(ctx, "/v1/decisions?ip="+checkIP, maxCheckBytes, func(dec *json.Decoder) error {
		var list []Decision // null or a list
		if err := dec.Decode(&list); err != nil {
			return err
		}
		return expectEOF(dec)
	})
}

func (c *Client) get(ctx context.Context, pathQuery string, limit int64, decode func(*json.Decoder) error) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(c.BaseURL, "/")+pathQuery, nil)
	if err != nil {
		return errConnect
	}
	req.Header.Set("X-Api-Key", c.Key)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "npme-bouncer/"+c.Version)
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return classify(err)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return ErrKeyRejected
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		return errRedirect
	case resp.StatusCode != http.StatusOK:
		return classError("HTTP " + strconv.Itoa(resp.StatusCode))
	}
	body := &capReader{r: resp.Body, left: limit}
	if err := decode(json.NewDecoder(body)); err != nil {
		if body.over {
			return errTooLarge
		}
		var ce classError
		if errors.As(err, &ce) {
			return err
		}
		var se *json.SyntaxError
		var te *json.UnmarshalTypeError
		if errors.As(err, &se) || errors.As(err, &te) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
			return errInvalid
		}
		return classify(err) // the connection broke while the body was read
	}
	return nil
}

// decodeStream reads {"new": [...]|null, "deleted": [...]|null} one decision at a time. The LAPI writes both keys
// (null or [] when empty) in a startup answer, so a startup answer with neither is invalid, never an empty state; a
// delta answer without changes may be {}.
func decodeStream(dec *json.Decoder, out *Stream, startup bool) error {
	if err := expectDelim(dec, '{'); err != nil {
		return err
	}
	seen := false
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		key, _ := tok.(string)
		var dst *[]Decision
		switch key {
		case "new":
			dst = &out.New
		case "deleted":
			dst = &out.Deleted
		default:
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return err
			}
			continue
		}
		if err := decodeList(dec, dst); err != nil {
			return err
		}
		seen = true
	}
	if err := expectDelim(dec, '}'); err != nil {
		return err
	}
	if startup && !seen {
		return errInvalid
	}
	return expectEOF(dec)
}

// decodeList reads null or an array of decisions into dst.
func decodeList(dec *json.Decoder, dst *[]Decision) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if tok == nil {
		return nil
	}
	if d, ok := tok.(json.Delim); !ok || d != '[' {
		return errInvalid
	}
	for dec.More() {
		var d Decision
		if err := dec.Decode(&d); err != nil {
			return err
		}
		*dst = append(*dst, d)
	}
	return expectDelim(dec, ']')
}

func expectDelim(dec *json.Decoder, want json.Delim) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if d, ok := tok.(json.Delim); !ok || d != want {
		return errInvalid
	}
	return nil
}

func expectEOF(dec *json.Decoder) error {
	if _, err := dec.Token(); err != io.EOF {
		return errInvalid
	}
	return nil
}

// capReader fails once more than left bytes were read.
type capReader struct {
	r    io.Reader
	left int64
	over bool
}

func (c *capReader) Read(p []byte) (int, error) {
	if c.left <= 0 {
		// one more byte tells a body of exactly the limit from a longer one
		var one [1]byte
		n, err := c.r.Read(one[:])
		if n > 0 {
			c.over = true
			return 0, errTooLarge
		}
		return 0, err
	}
	if int64(len(p)) > c.left {
		p = p[:c.left]
	}
	n, err := c.r.Read(p)
	c.left -= int64(n)
	return n, err
}

// classify maps a transport error to a fixed class.
func classify(err error) error {
	var ne net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
		return errTimeout
	}
	var (
		cert  x509.UnknownAuthorityError
		host  x509.HostnameError
		inv   x509.CertificateInvalidError
		verr  *tls.CertificateVerificationError
		rec   tls.RecordHeaderError
		alert tls.AlertError
	)
	if errors.As(err, &cert) || errors.As(err, &host) || errors.As(err, &inv) || errors.As(err, &verr) ||
		errors.As(err, &rec) || errors.As(err, &alert) {
		return errTLS
	}
	return errConnect
}
