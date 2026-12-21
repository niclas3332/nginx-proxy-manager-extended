package notify

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/certs"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

const (
	workerInterval = 10 * time.Second
	pruneInterval  = time.Hour
	drainTimeout   = 5 * time.Second
	sendTimeout    = 20 * time.Second
	deliveryBatch  = 20
	maxAttempts    = 4
	deliveryMaxAge = 24 * time.Hour
	dedupMaxAge    = 400 * 24 * time.Hour

	maxTitle      = 200
	maxMessage    = 2000
	maxFieldValue = 1000
	maxBody       = 4000
	maxErrorText  = 500
)

// retryDelays are the waits after the 1st, 2nd and 3rd failed attempt.
var retryDelays = []time.Duration{time.Minute, 5 * time.Minute, 30 * time.Minute}

// queued is one operation of the bus: an event to store, or a resolve that clears deduplication.
type queued struct {
	event    events.Event
	resolve  bool
	typ, key string
	at       time.Time // time of the resolve
}

// Publish enqueues e and returns at once. A full queue drops it (metric + a warning at most once a minute).
func (s *Service) Publish(e events.Event) {
	if s == nil {
		return
	}
	e.HostIDs = slices.Clone(e.HostIDs)
	e.Fields = maps.Clone(e.Fields)
	if e.Time.IsZero() {
		e.Time = s.now()
	}
	s.enqueue(queued{event: e})
}

// Resolve enqueues the end of a condition: the next event of the type and key notifies at once.
func (s *Service) Resolve(eventType, key string) {
	if s == nil {
		return
	}
	if key == "" {
		key = eventType
	}
	s.enqueue(queued{resolve: true, typ: eventType, key: key, at: s.now()})
}

func (s *Service) enqueue(op queued) {
	select {
	case s.queue <- op:
		return
	default:
	}
	if s.metrics != nil {
		s.metrics.NotificationEventDropped()
	}
	now := s.now().UnixMilli()
	last := s.lastDropWarn.Load()
	if now-last >= time.Minute.Milliseconds() && s.lastDropWarn.CompareAndSwap(last, now) {
		typ := op.event.Type
		if op.resolve {
			typ = op.typ
		}
		s.log.Warn("notification queue is full, event dropped", "type", typ)
	}
}

// QueueFill returns the number of events waiting in the publisher queue and its capacity.
func (s *Service) QueueFill() (n, capacity int) { return len(s.queue), cap(s.queue) }

func (s *Service) kick() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// Run stores queued events, sends due deliveries, prunes the history and watches certificate expiry until ctx is cancelled. Then it stores
// what is still queued (at most 5 s), sends nothing more and returns.
func (s *Service) Run(ctx context.Context) {
	var wg sync.WaitGroup
	wg.Go(func() { s.worker(ctx) })
	wg.Go(func() { s.pruneLoop(ctx) })
	wg.Go(func() { s.expiryLoop(ctx) })
	wg.Go(func() { s.releaseLoop(ctx) })
	s.dispatch(ctx)
	wg.Wait()
}

func (s *Service) dispatch(ctx context.Context) {
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
		case op := <-s.queue:
			s.handleLogged(context.WithoutCancel(ctx), op)
		}
	}
	dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), drainTimeout)
	defer cancel()
	for dctx.Err() == nil {
		select {
		case op := <-s.queue:
			s.handleLogged(dctx, op)
		default:
			return
		}
	}
	if n := len(s.queue); n > 0 {
		s.log.Warn("notification events not stored at shutdown", "count", n)
	}
}

func (s *Service) handleLogged(ctx context.Context, op queued) {
	if err := s.handle(ctx, op); err != nil {
		typ := op.event.Type
		if op.resolve {
			typ = op.typ
		}
		s.log.Error("storing a notification event failed", "type", typ, "error", err)
	}
}

func (s *Service) worker(ctx context.Context) {
	t := time.NewTicker(workerInterval)
	defer t.Stop()
	for ctx.Err() == nil {
		if err := s.deliverDue(ctx); err != nil && ctx.Err() == nil {
			s.log.Error("sending notifications failed", "error", err)
		}
		select {
		case <-ctx.Done():
		case <-t.C:
		case <-s.wake:
		}
	}
}

func (s *Service) pruneLoop(ctx context.Context) {
	t := time.NewTicker(pruneInterval)
	defer t.Stop()
	for ctx.Err() == nil {
		if err := s.prune(ctx); err != nil && ctx.Err() == nil {
			s.log.Error("pruning the notification history failed", "error", err)
		}
		select {
		case <-ctx.Done():
		case <-t.C:
		}
	}
}

// prune deletes events older than history_days and dedup rows older than 400 days.
func (s *Service) prune(ctx context.Context) error {
	st, err := s.repo.LoadSettings(ctx)
	if err != nil {
		s.log.Warn("stored notification settings are unreadable, using the defaults", "error", err)
		st = DefaultSettings()
	}
	now := s.now()
	n, err := s.repo.Prune(ctx, now.AddDate(0, 0, -st.HistoryDays), now.Add(-dedupMaxAge))
	if n > 0 {
		s.log.Info("notification history pruned", "rows", n)
	}
	return err
}

// normalize fills defaults and cuts the texts of e.
func normalize(e events.Event, t events.Type) EventRecord {
	sev := e.Severity
	if sev != events.Info && sev != events.Warning && sev != events.Critical {
		sev = t.Severity
	}
	key := e.Key
	if key == "" {
		key = e.Type
	}
	title := strings.TrimSpace(e.Title)
	if title == "" {
		title = t.Name
	}
	fields := make(map[string]string, len(e.Fields))
	for k, v := range e.Fields {
		fields[k] = truncateRunes(v, maxFieldValue)
	}
	hostIDs := e.HostIDs
	if hostIDs == nil {
		hostIDs = []string{}
	}
	return EventRecord{
		Time: time.UnixMilli(e.Time.UnixMilli()).UTC(), Type: e.Type, Severity: sev, Key: key,
		Title: truncateRunes(title, maxTitle), Message: truncateRunes(e.Message, maxMessage),
		HostIDs: hostIDs, Fields: fields, Path: e.Path,
	}
}

// ruleMatches: enabled rule, the type is selected (or "*" for every non-internal type) and the host filter
// matches (Ruling 23: a filter applies only to host-scoped types; other types never match a filtered rule).
func ruleMatches(r Rule, t events.Type, hostIDs []string) bool {
	if !r.Enabled || t.Internal {
		return false
	}
	if !(len(r.EventTypes) == 1 && r.EventTypes[0] == "*") && !slices.Contains(r.EventTypes, t.ID) {
		return false
	}
	if len(r.HostIDs) == 0 {
		return true
	}
	if !t.HostScoped {
		return false
	}
	return slices.ContainsFunc(hostIDs, func(id string) bool { return slices.Contains(r.HostIDs, id) })
}

// decide reports whether an event creates a delivery: the first of its key always, a repeated one only after
// the rule's repeat interval (0 = never).
func decide(r Rule, lastSent time.Time, found bool, now time.Time) (send bool) {
	if !found {
		return true
	}
	if r.RepeatMinutes <= 0 {
		return false
	}
	return !now.Before(lastSent.Add(time.Duration(r.RepeatMinutes) * time.Minute))
}

// quietUntil reports whether t is inside the window start–end ("HH:MM" in loc; it may cross midnight) and
// when the window ends.
func quietUntil(start, end string, t time.Time, loc *time.Location) (until time.Time, quiet bool) {
	sm, ok1 := minuteOfDay(start)
	em, ok2 := minuteOfDay(end)
	if !ok1 || !ok2 || sm == em {
		return time.Time{}, false
	}
	lt := t.In(loc)
	cur := lt.Hour()*60 + lt.Minute()
	endOn := func(dayOffset int) time.Time {
		return time.Date(lt.Year(), lt.Month(), lt.Day()+dayOffset, em/60, em%60, 0, 0, loc)
	}
	if sm < em {
		if cur >= sm && cur < em {
			return endOn(0), true
		}
		return time.Time{}, false
	}
	switch {
	case cur >= sm:
		return endOn(1), true
	case cur < em:
		return endOn(0), true
	}
	return time.Time{}, false
}

func minuteOfDay(hhmm string) (int, bool) {
	if !hhmmRe.MatchString(hhmm) {
		return 0, false
	}
	h, _ := strconv.Atoi(hhmm[:2])
	m, _ := strconv.Atoi(hhmm[3:])
	return h*60 + m, true
}

// errRepeatNotSent rolls back a repeat event that no rule sends.
var errRepeatNotSent = errors.New("repeat event not sent")

// handle stores an event with its deliveries in one transaction, or clears the deduplication of a resolve. A
// repeat event (a reminder of an open condition) is stored only when a rule sends it, and only with the deliveries
// of the sending rules.
func (s *Service) handle(ctx context.Context, op queued) error {
	if op.resolve {
		s.noteFleetResolve(op.typ, op.key, op.at)
		return s.repo.ClearDedup(ctx, s.st.DB, op.typ, op.key)
	}
	t, ok := events.Lookup(op.event.Type)
	if !ok {
		s.log.Warn("notification event of an unknown type dropped", "type", op.event.Type)
		return nil
	}
	ev := normalize(op.event, t)
	now := s.stamp()
	var suppressed []string // channel types
	pending := false
	err := s.write(ctx, false, func(tx *sql.Tx) error {
		if err := s.repo.InsertEvent(ctx, tx, &ev); err != nil {
			return err
		}
		if t.Internal {
			return nil
		}
		rules, err := s.repo.ListRules(ctx, tx)
		if err != nil {
			return err
		}
		chans, err := s.repo.ListChannels(ctx, tx, false) // fan-out needs no secrets
		if err != nil {
			return err
		}
		byID := make(map[string]Channel, len(chans))
		for _, c := range chans {
			byID[c.ID] = c
		}
		for _, r := range rules {
			if !ruleMatches(r, t, ev.HostIDs) {
				continue
			}
			var targets []Channel
			for _, id := range r.ChannelIDs {
				if c, ok := byID[id]; ok && c.Enabled {
					targets = append(targets, c)
				}
			}
			if len(targets) == 0 {
				continue
			}
			last, found, err := s.repo.LastSent(ctx, tx, r.ID, ev.Type, ev.Key)
			if err != nil {
				return err
			}
			send := decide(r, last, found, now)
			if op.event.Repeat && !send {
				continue
			}
			// Critical events ignore quiet hours; a reminder has the severity of its first event.
			var quietEnd time.Time
			quiet := false
			if send && r.QuietStart != "" && ev.Severity != events.Critical {
				quietEnd, quiet = quietUntil(r.QuietStart, r.QuietEnd, now, s.loc)
			}
			if op.event.Repeat && quiet {
				// A reminder inside the rule's quiet hours is dropped, not held: held reminders would all go out at
				// the quiet end. The first reminder after the quiet end is sent (nothing was marked sent).
				continue
			}
			status, reason, next := "suppressed", "duplicate", time.Time{}
			if send {
				if err := s.repo.MarkSent(ctx, tx, r.ID, ev.Type, ev.Key, now); err != nil {
					return err
				}
				status, reason, next = "pending", "", now
				if quiet {
					reason, next = "quiet_hours", quietEnd
				}
			}
			for _, c := range targets {
				d := Delivery{EventID: ev.ID, RuleID: r.ID, RuleName: r.Name, ChannelID: c.ID, ChannelName: c.Name,
					ChannelType: c.Type, Status: status, Reason: reason, NextAttemptAt: next}
				if err := s.repo.InsertDelivery(ctx, tx, &d); err != nil {
					return err
				}
				if status == "suppressed" {
					suppressed = append(suppressed, c.Type)
				} else {
					pending = true
				}
			}
		}
		if op.event.Repeat && !pending {
			return errRepeatNotSent
		}
		return nil
	})
	if errors.Is(err, errRepeatNotSent) {
		return nil
	}
	if err != nil {
		return err
	}
	s.countEvent(ev.Type)
	for _, ct := range suppressed {
		s.countDelivery(ct, "suppressed")
	}
	if pending {
		s.kick()
	}
	return nil
}

// hostInfo is what messages need from the hosts: names and domains by ID, and the admin URL.
type hostInfo struct {
	byID     map[string]hosts.Host
	adminURL string // "https://" + first domain of the enabled admin host, else ""
}

func (s *Service) hostInfo(ctx context.Context) hostInfo {
	hi := hostInfo{byID: map[string]hosts.Host{}}
	if s.hosts == nil {
		return hi
	}
	list, err := s.hosts.ListHosts(ctx)
	if err != nil {
		s.log.Warn("listing hosts for notifications failed", "error", err)
		return hi
	}
	for _, h := range list {
		hi.byID[h.ID] = h
		if hi.adminURL == "" && h.Kind == hosts.KindAdmin && h.Enabled && len(h.Domains) > 0 {
			hi.adminURL = "https://" + h.Domains[0]
		}
	}
	return hi
}

func severityColor(sev events.Severity) int {
	switch sev {
	case events.Critical:
		return colorCritical
	case events.Warning:
		return colorWarning
	}
	return colorInfo
}

// message builds what the senders get from a stored event.
func (s *Service) message(ev EventRecord, hi hostInfo) Message {
	t, _ := events.Lookup(ev.Type)
	link := ""
	if hi.adminURL != "" && strings.HasPrefix(ev.Path, "/") {
		link = hi.adminURL + ev.Path
	}
	th := []TemplateHost{}
	var names []string
	for _, id := range ev.HostIDs {
		if h, ok := hi.byID[id]; ok {
			th = append(th, TemplateHost{ID: h.ID, Name: h.Name, Domains: slices.Clone(h.Domains)})
			names = append(names, h.Name)
		}
	}
	var extra []string
	if len(names) > 0 {
		extra = append(extra, "Hosts: "+strings.Join(names, ", "))
	}
	if link != "" {
		extra = append(extra, "Open: "+link)
	}
	body := ev.Message
	if len(extra) > 0 {
		if body != "" {
			body += "\n\n"
		}
		body += strings.Join(extra, "\n")
	}
	fields := maps.Clone(ev.Fields)
	if fields == nil {
		fields = map[string]string{}
	}
	sum := sha256.Sum256([]byte(ev.Key))
	return Message{
		EventType: t, Severity: ev.Severity, Title: ev.Title, Body: truncateRunes(body, maxBody), URL: link, Path: ev.Path,
		Tag: ev.Type + ":" + hex.EncodeToString(sum[:6]),
		Data: TemplateData{
			Type: ev.Type, TypeName: t.Name, Severity: string(ev.Severity), Title: ev.Title, Message: ev.Message,
			Time: ev.Time.UTC().Format(time.RFC3339), URL: link, Color: severityColor(ev.Severity), Hosts: th,
			Fields: fields, Version: s.version, AdminURL: hi.adminURL,
		},
	}
}

func permanent(err error) bool {
	var se *SendError
	return errors.As(err, &se) && se.Permanent
}

// errorText is the stored and returned form of a send error: SendError text, scrubbed of the channel's secrets.
func errorText(err error, ch Channel) string {
	text := "send failed"
	var se *SendError
	switch {
	case errors.As(err, &se):
		text = se.Text
	case errors.Is(err, context.DeadlineExceeded):
		text = "timeout"
	}
	return truncateRunes(certs.Scrub(text, ch.Secrets), maxErrorText)
}

// deliverDue sends the due deliveries in batches of 20 until none is left. Sends run outside any transaction.
func (s *Service) deliverDue(ctx context.Context) error {
	for ctx.Err() == nil {
		list, err := s.repo.DueDeliveries(ctx, s.st.DB, s.now(), deliveryBatch)
		if err != nil {
			return err
		}
		if len(list) == 0 {
			return nil
		}
		b := batch{hi: s.hostInfo(ctx), chans: map[string]*Channel{}, events: map[string]EventRecord{}}
		for _, d := range list {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err := s.deliver(ctx, &b, d); err != nil {
				return err
			}
		}
		if len(list) < deliveryBatch {
			return nil
		}
	}
	return ctx.Err()
}

type batch struct {
	hi     hostInfo
	chans  map[string]*Channel // nil value = deleted
	events map[string]EventRecord
}

func (s *Service) deliver(ctx context.Context, b *batch, d Delivery) error {
	if s.now().Sub(d.CreatedAt) >= deliveryMaxAge {
		return s.finish(ctx, d, "failed", "expired")
	}
	ch, ok := b.chans[d.ChannelID]
	if !ok {
		c, err := s.repo.GetChannel(ctx, s.st.DB, d.ChannelID, true)
		switch {
		case errors.Is(err, hosts.ErrNotFound):
		case err != nil:
			return err
		default:
			ch = &c
			s.warnUnreadable(c)
		}
		b.chans[d.ChannelID] = ch
	}
	if ch == nil {
		return s.finish(ctx, d, "failed", "channel_deleted")
	}
	if !ch.Enabled {
		return s.finish(ctx, d, "suppressed", "channel_disabled")
	}
	if ch.secretsUnreadable {
		d.LastError = secretsUnreadableText
		s.channelResult(ctx, ch.ID, s.stamp(), secretsUnreadableText)
		return s.finish(ctx, d, "failed", "permanent_error")
	}
	ev, ok := b.events[d.EventID]
	if !ok {
		var err error
		if ev, err = s.repo.GetEvent(ctx, s.st.DB, d.EventID); err != nil {
			if errors.Is(err, hosts.ErrNotFound) {
				return nil // pruned meanwhile, together with the delivery
			}
			return err
		}
		b.events[d.EventID] = ev
	}
	// A fleet outage that ended after the event: a retry would report something that is over.
	if s.fleetResolvedAfter(ev.Type, ev.Key, ev.Time) {
		return s.finish(ctx, d, "suppressed", "resolved")
	}

	sctx, cancel := context.WithTimeout(ctx, sendTimeout)
	sendErr := s.send(sctx, *ch, s.message(ev, b.hi))
	cancel()
	if sendErr != nil && ctx.Err() != nil {
		return ctx.Err() // shutdown: the delivery stays pending and is sent after the next start
	}

	ctx = context.WithoutCancel(ctx)
	at := s.stamp()
	d.Attempts++
	d.Reason = ""
	errText := ""
	if sendErr == nil {
		d.Status, d.LastError = "sent", ""
	} else {
		errText = errorText(sendErr, *ch)
		d.LastError = errText
		switch {
		case permanent(sendErr):
			d.Status, d.Reason = "failed", "permanent_error"
		case d.Attempts >= maxAttempts:
			d.Status = "failed"
		default:
			d.NextAttemptAt = at.Add(retryDelays[d.Attempts-1])
		}
	}
	s.channelResult(ctx, ch.ID, at, errText)
	if err := s.repo.UpdateDelivery(ctx, s.st.DB, &d); err != nil && !errors.Is(err, hosts.ErrNotFound) {
		return err
	}
	if d.Status != "pending" {
		s.countDelivery(d.ChannelType, d.Status)
	}
	return nil
}

// finish ends a delivery without sending it.
func (s *Service) finish(ctx context.Context, d Delivery, status, reason string) error {
	d.Status, d.Reason = status, reason
	if err := s.repo.UpdateDelivery(ctx, s.st.DB, &d); err != nil && !errors.Is(err, hosts.ErrNotFound) {
		return err
	}
	s.countDelivery(d.ChannelType, status)
	return nil
}
