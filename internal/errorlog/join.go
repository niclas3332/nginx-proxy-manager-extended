package errorlog

import (
	"time"
	"unicode/utf8"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
)

// Join and buffer limits (Rulings 3 and 6).
const (
	holdFor           = 2 * time.Second  // a 5xx access row waits this long for its error line
	causeTTL          = 10 * time.Second // a classified error line waits this long for its 5xx
	maxHeld           = 10000
	maxCauses         = 10000
	maxBuffer         = 20000
	storeBatch        = 500
	maxPath           = 2048
	finalizeEvery     = time.Second
	storeEvery        = 2 * time.Second
	finalStoreTimeout = 5 * time.Second
)

// connKey is an nginx connection: worker PID and connection serial number.
type connKey struct {
	pid  int
	conn int64
}

func (k connKey) valid() bool { return k.pid > 0 && k.conn > 0 }

type heldRow struct {
	key      connKey
	deadline time.Time
	row      analytics.ErrorRow
}

type causeLine struct {
	key            connKey
	expiry         time.Time
	cause, message string
	done           bool // used, replaced or dropped; the entry only waits in causeQ
}

// Observe counts the request for spike detection and holds a request with status 500 or higher for 2 s, so its
// error line can still arrive (Ruling 3). It runs on the access log worker: one short mutex, no I/O. A full hold
// list finalizes its oldest row early (held_full).
func (s *Service) Observe(r *analytics.Request) {
	now := s.now()
	if r.Status < 500 || analytics.RefusedByBlock(r.Blocked) { // a block response with a 5xx status is no error of the host
		s.mu.Lock()
		s.count(r, now.UnixMilli())
		s.mu.Unlock()
		return
	}
	h := heldRow{
		key:      connKey{pid: r.PID, conn: r.Conn},
		deadline: now.Add(holdFor),
		row: analytics.ErrorRow{TS: r.TS, HostID: r.HostID, Source: "request", Domain: r.Domain, Method: r.Method,
			Path: cut(r.Path, maxPath), Status: r.Status, UpstreamStatus: r.UpstreamStatus, UpstreamAddr: r.UpstreamAddr,
			RequestID: r.RequestID, RequestMS: r.RequestMS},
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.count(r, now.UnixMilli())
	if len(s.held) >= maxHeld {
		s.join(s.popHeld())
		s.m.ErrorDropped("held_full")
	}
	s.held = append(s.held, h)
}

// HandleDatagram handles one error log datagram. A classified http line waits 10 s for the 5xx of its connection;
// a classified stream line becomes a row at once. It runs on the error log worker: one short mutex, no I/O.
func (s *Service) HandleDatagram(b []byte) {
	l, err := ParseDatagram(b)
	if err != nil {
		s.m.ErrorLogLine("invalid")
		return
	}
	cause := Classify(l.Message)
	key := connKey{pid: l.PID, conn: l.Conn}
	if cause == "" || (!l.Stream && !key.valid()) {
		s.m.ErrorLogLine("ignored")
		return
	}
	s.m.ErrorLogLine("classified")
	now := s.now()
	if l.Stream {
		idx := s.hosts.Load()
		id := idx.ports[l.ServerPort]
		row := analytics.ErrorRow{TS: now.UnixMilli(), HostID: id, Source: "stream", Domain: idx.names[id], Cause: cause, Message: l.Message}
		s.mu.Lock()
		s.emit(row)
		s.mu.Unlock()
		return
	}
	c := &causeLine{key: key, expiry: now.Add(causeTTL), cause: cause, message: l.Message}
	s.mu.Lock()
	defer s.mu.Unlock()
	if old := s.causes[key]; old != nil {
		old.done = true
		s.m.ErrorLogLine("ignored")
	}
	if len(s.causeQ) >= maxCauses {
		s.dropCause()
	}
	s.causes[key] = c
	s.causeQ = append(s.causeQ, c)
}

// finalize joins every held row whose deadline is not after now (every held row when now is zero) and drops
// expired error lines (every line when now is zero). It returns the finalized rows. Called by RunStore and tests.
func (s *Service) finalize(now time.Time) []analytics.ErrorRow {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []analytics.ErrorRow
	for len(s.held) > 0 && (now.IsZero() || !s.held[0].deadline.After(now)) {
		out = append(out, s.join(s.popHeld()))
	}
	for len(s.causeQ) > 0 && (now.IsZero() || s.causeQ[0].done || !s.causeQ[0].expiry.After(now)) {
		s.dropCause()
	}
	return out
}

// join gives h the cause of the error line of its connection (the line is used up) or the fallback cause, adds the
// cause to the host's spike cause counts and emits the row. s.mu is held.
func (s *Service) join(h heldRow) analytics.ErrorRow {
	r := h.row
	if c := s.causes[h.key]; c != nil && h.key.valid() {
		r.Cause, r.Message = c.cause, c.message
		c.done = true
		delete(s.causes, h.key)
	} else {
		r.Cause = FallbackCause(r.Status, r.UpstreamStatus)
	}
	s.countCause(r)
	s.emit(r)
	return r
}

func (s *Service) popHeld() heldRow {
	h := s.held[0]
	s.held[0] = heldRow{}
	s.held = s.held[1:]
	return h
}

// dropCause removes the oldest entry of causeQ; an unused line counts as ignored. s.mu is held.
func (s *Service) dropCause() {
	c := s.causeQ[0]
	s.causeQ[0] = nil
	s.causeQ = s.causeQ[1:]
	if c.done {
		return
	}
	c.done = true
	if s.causes[c.key] == c {
		delete(s.causes, c.key)
	}
	s.m.ErrorLogLine("ignored")
}

// emit counts the row's cause and buffers it when the sink stores it: request rows by their host's privacy level,
// stream and system rows by the global level (Ruling 6). A full buffer drops the row (buffer_full). s.mu is held.
func (s *Service) emit(r analytics.ErrorRow) {
	s.m.ErrorCause(r.Cause)
	scope := "" // the global level
	if r.Source == "request" {
		scope = r.HostID
	}
	if s.sink == nil || !s.sink.StoresRequests(scope) {
		return
	}
	if len(s.buf) >= maxBuffer {
		s.m.ErrorDropped("buffer_full")
		return
	}
	s.buf = append(s.buf, r)
	if len(s.buf) >= storeBatch {
		select {
		case s.kick <- struct{}{}:
		default:
		}
	}
}

// cut shortens s to at most n bytes without splitting a UTF-8 sequence.
func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}
