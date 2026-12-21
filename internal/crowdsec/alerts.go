package crowdsec

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Alert push (P18 g3a #2): with machine credentials npme logs in at /v1/watchers/login and pushes every scanner auto
// block as an alert with a ban decision (scenario npme/scanner, a honeypot block npme/honeypot), so the other bouncers
// of the LAPI block it too.
// The scanner never waits: PushBlock only queues; a full queue drops the alert (counted).

const (
	alertScenario    = "npme/scanner"
	honeypotScenario = "npme/honeypot"
	alertQueueSize   = 1024
	alertBatch       = 50
	alertMaxTries    = 8
	alertMaxBackoff  = 5 * time.Minute
	loginMargin      = time.Minute // log in again this long before the token expires
	maxLoginBytes    = 64 << 10
	maxAlertsBytes   = 1 << 20
)

// ErrMachineRejected is the class of a 401/403 answer of the watcher login.
var ErrMachineRejected = classError("machine credentials rejected")

type pendingAlert struct {
	target   netip.Prefix
	until    time.Time
	patterns []string
	scenario string // "" = alertScenario
	at       time.Time
	tries    int
}

// alertState is the queue and the login state of the alert push.
type alertState struct {
	queue chan pendingAlert

	mu        sync.Mutex
	token     string
	expires   time.Time
	state     string // ok | failing ("" before the first push)
	lastError string
	resetGen  uint64
	// cancelled: targets npme unblocked, with the time; alerts of such a target queued until then are not sent
	cancelled map[netip.Prefix]time.Time
	// sending: the targets of the batch RunAlerts is pushing now; sendDone is closed when that push ends
	sending  map[netip.Prefix]struct{}
	sendDone chan struct{}
}

// maxCancelled bounds cancelled; entries are never pruned by age, because an alert can wait in the queue for hours
// while the LAPI fails. Only manual unblocks add entries.
const maxCancelled = 4096

func newAlertState() alertState { return alertState{queue: make(chan pendingAlert, alertQueueSize)} }

// reset forgets the token: the machine credentials or the LAPI changed.
func (a *alertState) reset() {
	a.mu.Lock()
	a.token, a.expires, a.state, a.lastError = "", time.Time{}, "", ""
	a.resetGen++
	a.mu.Unlock()
}

func (a *alertState) status() (string, string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.state == "" {
		return "ok", ""
	}
	return a.state, a.lastError
}

// cancel makes RunAlerts drop the alerts of target queued until now (npme unblocked it). When an alert of target is
// being pushed right now, it returns a channel that is closed when that push ends (else nil). Above maxCancelled
// entries the oldest is dropped.
func (a *alertState) cancel(target netip.Prefix, now time.Time) <-chan struct{} {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cancelled == nil {
		a.cancelled = map[netip.Prefix]time.Time{}
	}
	if _, ok := a.cancelled[target]; !ok && len(a.cancelled) >= maxCancelled {
		var oldest netip.Prefix
		var at time.Time
		for p, t := range a.cancelled {
			if at.IsZero() || t.Before(at) {
				oldest, at = p, t
			}
		}
		delete(a.cancelled, oldest)
	}
	a.cancelled[target] = now
	if _, ok := a.sending[target]; ok {
		return a.sendDone
	}
	return nil
}

// startSend returns the alerts of batch that were not cancelled meanwhile (a new slice) and records their targets as
// pushed now; endSend ends it. The check and the record share one lock with cancel, so an unblock either drops the
// alert here or waits for the push (it never deletes a decision that the push then creates again). Without alerts
// left it records nothing (no endSend).
func (a *alertState) startSend(batch []pendingAlert) []pendingAlert {
	a.mu.Lock()
	defer a.mu.Unlock()
	send := make([]pendingAlert, 0, len(batch))
	for _, x := range batch {
		if t, ok := a.cancelled[x.target]; ok && !x.at.After(t) {
			continue
		}
		send = append(send, x)
	}
	if len(send) == 0 {
		return nil
	}
	a.sending = make(map[netip.Prefix]struct{}, len(send))
	for _, x := range send {
		a.sending[x.target] = struct{}{}
	}
	a.sendDone = make(chan struct{})
	return send
}

func (a *alertState) endSend() {
	a.mu.Lock()
	defer a.mu.Unlock()
	close(a.sendDone)
	a.sending, a.sendDone = nil, nil
}

// isCancelled reports whether target was unblocked at or after the alert was queued at at.
func (a *alertState) isCancelled(target netip.Prefix, at time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	t, ok := a.cancelled[target]
	return ok && !at.After(t)
}

// PushBlock queues an alert for a scanner auto block of target until until. It never blocks: without machine
// credentials (or while CrowdSec is off) nothing is queued; a full queue drops the alert.
func (s *Service) PushBlock(target netip.Prefix, until time.Time, patterns []string) {
	s.PushBlockScenario(target, until, patterns, alertScenario)
}

// PushBlockScenario is PushBlock with the scenario of the alert: npme/scanner, or npme/honeypot for a honeypot block
// (any other value is npme/scanner).
func (s *Service) PushBlockScenario(target netip.Prefix, until time.Time, patterns []string, scenario string) {
	if scenario != honeypotScenario {
		scenario = alertScenario
	}
	s.mu.Lock()
	on := s.set.Enabled && s.set.MachineID != "" && s.sec.machinePassword != ""
	s.mu.Unlock()
	if !on || !target.IsValid() {
		return
	}
	select {
	case s.alerts.queue <- pendingAlert{target: target, until: until, patterns: patterns, scenario: scenario, at: s.now()}:
	default:
		s.m.CrowdSecAlert("dropped", 1)
	}
}

// RunAlerts sends queued alerts until ctx ends; failed sends are retried with backoff (at most 8 tries per alert,
// expired blocks are dropped). Unsent alerts are dropped at shutdown.
func (s *Service) RunAlerts(ctx context.Context) {
	var (
		pending []pendingAlert
		next    time.Time // earliest next send after a failure
	)
	failures := 0
	for {
		var (
			timer <-chan time.Time
			t     *time.Timer
		)
		if len(pending) > 0 {
			t = time.NewTimer(max(time.Until(next), 0))
			timer = t.C
		}
		stop := func() {
			if t != nil {
				t.Stop()
			}
		}
		select {
		case <-ctx.Done():
			stop()
			s.m.CrowdSecAlert("dropped", len(pending))
			return
		case a := <-s.alerts.queue:
			stop()
			pending = append(pending, a)
			continue
		case <-timer:
		}
	drain:
		for len(pending) < alertBatch*4 {
			select {
			case a := <-s.alerts.queue:
				pending = append(pending, a)
			default:
				break drain
			}
		}
		now := s.now()
		pending = s.dropStale(pending, now)
		if len(pending) == 0 {
			failures = 0
			continue
		}
		batch := pending[:min(alertBatch, len(pending))]
		send := s.alerts.startSend(batch)
		if n := len(batch) - len(send); n > 0 {
			s.m.CrowdSecAlert("dropped", n) // unblocked since dropStale
		}
		if len(send) == 0 {
			pending = pending[len(batch):]
			continue
		}
		err := s.sendAlerts(ctx, send, now)
		s.alerts.endSend()
		if ctx.Err() != nil {
			s.m.CrowdSecAlert("dropped", len(pending)-(len(batch)-len(send)))
			return
		}
		if err == nil {
			s.m.CrowdSecAlert("sent", len(send))
			pending = pending[len(batch):]
			failures = 0
			s.alerts.mu.Lock()
			s.alerts.state, s.alerts.lastError = "ok", ""
			s.alerts.mu.Unlock()
			continue
		}
		failures++
		next = time.Now().Add(min(backoff(2*time.Second, failures), alertMaxBackoff))
		s.m.CrowdSecAlert("failed", len(send))
		class := ErrorClass(err)
		s.alerts.mu.Lock()
		if s.alerts.state != "failing" || s.alerts.lastError != class {
			s.log.Warn("crowdsec: pushing scanner blocks as alerts failed; retrying", "error", class)
		}
		s.alerts.state, s.alerts.lastError = "failing", class
		s.alerts.mu.Unlock()
		for i := range send {
			send[i].tries++
		}
		pending = append(send, pending[len(batch):]...) // the cancelled ones of batch are gone
	}
}

// dropStale drops alerts whose block ended, was unblocked or that failed too often, and every alert while the push is
// off.
func (s *Service) dropStale(l []pendingAlert, now time.Time) []pendingAlert {
	s.mu.Lock()
	on := s.set.Enabled && s.set.MachineID != "" && s.sec.machinePassword != ""
	s.mu.Unlock()
	out := l[:0]
	dropped := 0
	for _, a := range l {
		if !on || a.tries >= alertMaxTries || (!a.until.IsZero() && !now.Before(a.until)) || s.alerts.isCancelled(a.target, a.at) {
			dropped++
			continue
		}
		out = append(out, a)
	}
	s.m.CrowdSecAlert("dropped", dropped)
	return out
}

// sendAlerts posts the batch with the machine token (withMachine: logs in when needed, a 401 forgets the token).
func (s *Service) sendAlerts(ctx context.Context, batch []pendingAlert, now time.Time) error {
	return s.withMachine(ctx, func(c *Client, token string) error {
		return c.PostAlerts(ctx, token, buildAlerts(batch, now))
	})
}

// withMachine runs fn with a machine token: the cached token of the alert push, else a new login at
// /v1/watchers/login. A 401/403 answer of fn forgets the token; a cached token is then replaced by one new login and
// fn runs once more. A rejected login or a second rejection is ErrMachineRejected.
func (s *Service) withMachine(ctx context.Context, fn func(c *Client, token string) error) error {
	s.mu.Lock()
	set, password := s.set, s.sec.machinePassword
	s.mu.Unlock()
	c := &Client{BaseURL: set.LAPIURL, Version: s.o.Version, HTTP: s.o.HTTP}
	for retried := false; ; retried = true {
		token, gen, cached, err := s.machineToken(ctx, c, set.MachineID, password)
		if err != nil {
			return err
		}
		err = fn(c, token)
		if !errors.Is(err, ErrKeyRejected) {
			return err
		}
		s.alerts.mu.Lock()
		if s.alerts.resetGen == gen && s.alerts.token == token {
			s.alerts.token = ""
		}
		s.alerts.mu.Unlock()
		if !cached || retried {
			return ErrMachineRejected
		}
	}
}

// machineToken returns the cached token while it is valid for at least loginMargin, else logs in and caches the new
// token (unless the machine settings changed meanwhile). cached reports a token from the cache.
func (s *Service) machineToken(ctx context.Context, c *Client, machineID, password string) (token string, gen uint64, cached bool, err error) {
	now := s.now()
	s.alerts.mu.Lock()
	token, expires, gen := s.alerts.token, s.alerts.expires, s.alerts.resetGen
	s.alerts.mu.Unlock()
	if token != "" && now.Add(loginMargin).Before(expires) {
		return token, gen, true, nil
	}
	t, exp, err := c.Login(ctx, machineID, password)
	if err != nil {
		if errors.Is(err, ErrKeyRejected) {
			return "", gen, false, ErrMachineRejected
		}
		return "", gen, false, err
	}
	if exp.IsZero() {
		exp = now.Add(time.Hour)
	}
	s.alerts.mu.Lock()
	if s.alerts.resetGen == gen {
		s.alerts.token, s.alerts.expires = t, exp
	}
	s.alerts.mu.Unlock()
	return t, gen, false, nil
}

// alert is one alert of POST /v1/alerts (the required fields of the LAPI's Alert model).
type alert struct {
	Scenario        string          `json:"scenario"`
	ScenarioHash    string          `json:"scenario_hash"`
	ScenarioVersion string          `json:"scenario_version"`
	Message         string          `json:"message"`
	EventsCount     int             `json:"events_count"`
	StartAt         string          `json:"start_at"`
	StopAt          string          `json:"stop_at"`
	Capacity        int             `json:"capacity"`
	Leakspeed       string          `json:"leakspeed"`
	Simulated       bool            `json:"simulated"`
	Remediation     bool            `json:"remediation"`
	Events          []any           `json:"events"`
	Source          alertSource     `json:"source"`
	Decisions       []alertDecision `json:"decisions"`
}

type alertSource struct {
	Scope string `json:"scope"`
	Value string `json:"value"`
	IP    string `json:"ip,omitempty"`
	Range string `json:"range,omitempty"`
}

type alertDecision struct {
	Origin   string `json:"origin"`
	Type     string `json:"type"`
	Scope    string `json:"scope"`
	Value    string `json:"value"`
	Duration string `json:"duration"`
	Scenario string `json:"scenario"`
}

// buildAlerts turns queued blocks into alerts: one ban decision each, for the rest of the block (at least a minute;
// a block until unblocked is pushed for 30 days).
func buildAlerts(batch []pendingAlert, now time.Time) []alert {
	out := make([]alert, 0, len(batch))
	for _, a := range batch {
		dur := 30 * 24 * time.Hour
		if !a.until.IsZero() {
			dur = max(a.until.Sub(now), time.Minute)
		}
		dur = dur.Round(time.Second)
		scope, value, src := "Ip", a.target.Addr().String(), alertSource{}
		if a.target.Bits() != a.target.Addr().BitLen() {
			scope, value = "Range", a.target.String()
			src = alertSource{Scope: scope, Value: value, Range: value}
		} else {
			src = alertSource{Scope: scope, Value: value, IP: value}
		}
		scenario, msg := alertScenario, "npme scanner blocker blocked "+value
		if a.scenario == honeypotScenario {
			scenario, msg = honeypotScenario, "npme honeypot blocked "+value
		}
		if len(a.patterns) > 0 {
			msg += " (patterns: " + strings.Join(a.patterns[:min(3, len(a.patterns))], ", ") + ")"
		}
		at := a.at.UTC().Format(time.RFC3339)
		out = append(out, alert{
			Scenario: scenario, Message: msg, EventsCount: 1, StartAt: at, StopAt: at, Leakspeed: "0s",
			Remediation: true, Events: []any{}, Source: src,
			Decisions: []alertDecision{{Origin: "crowdsec", Type: TypeBan, Scope: scope, Value: value, Duration: dur.String(), Scenario: scenario}},
		})
	}
	return out
}

// Login calls POST /v1/watchers/login and returns the JWT and its expiry. 401/403 → ErrKeyRejected.
func (c *Client) Login(ctx context.Context, machineID, password string) (string, time.Time, error) {
	body, _ := json.Marshal(map[string]any{"machine_id": machineID, "password": password, "scenarios": []string{alertScenario, honeypotScenario}})
	var out struct {
		Token  string `json:"token"`
		Expire string `json:"expire"`
	}
	if err := c.post(ctx, "/v1/watchers/login", "", body, maxLoginBytes, &out); err != nil {
		return "", time.Time{}, err
	}
	if out.Token == "" {
		return "", time.Time{}, errInvalid
	}
	exp, _ := time.Parse(time.RFC3339, out.Expire)
	return out.Token, exp, nil
}

// PostAlerts calls POST /v1/alerts with the JWT. 401/403 → ErrKeyRejected.
func (c *Client) PostAlerts(ctx context.Context, token string, alerts []alert) error {
	body, err := json.Marshal(alerts)
	if err != nil {
		return err
	}
	var ids []string
	return c.post(ctx, "/v1/alerts", token, body, maxAlertsBytes, &ids)
}

// post sends a JSON body; token "" = no Authorization. A 2xx answer is decoded into out (an empty body is fine).
func (c *Client) post(ctx context.Context, path, token string, body []byte, limit int64, out any) error {
	return c.send(ctx, http.MethodPost, path, token, body, limit, out)
}

// statusError is a non-2xx answer besides 401/403 and redirects; its text is the fixed class "HTTP <status>". message
// is the "message" field of the LAPI's error answer: matched only, never shown or logged.
type statusError struct {
	code    int
	message string
}

func (e *statusError) Error() string { return "HTTP " + strconv.Itoa(e.code) }

// send sends a request (body nil = none) with the JWT; token "" = no Authorization. 401/403 → ErrKeyRejected. A 2xx
// answer is decoded into out (an empty body is fine).
func (c *Client) send(ctx context.Context, method, path, token string, body []byte, limit int64, out any) error {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.BaseURL, "/")+path, rd)
	if err != nil {
		return errConnect
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "npme-bouncer/"+c.Version)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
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
	case resp.StatusCode < 200 || resp.StatusCode > 299:
		se := &statusError{code: resp.StatusCode}
		var msg struct {
			Message string `json:"message"`
		}
		if b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<10)); err == nil && json.Unmarshal(b, &msg) == nil {
			se.message = msg.Message
		}
		return se
	}
	b, err := io.ReadAll(&capReader{r: resp.Body, left: limit})
	if err != nil {
		if errors.Is(err, errTooLarge) {
			return errTooLarge
		}
		return classify(err)
	}
	if len(bytes.TrimSpace(b)) == 0 {
		return nil
	}
	if json.Unmarshal(b, out) != nil {
		return errInvalid
	}
	return nil
}
