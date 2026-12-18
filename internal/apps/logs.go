package apps

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sandbox"
)

// Log limits of Ruling 21.
const (
	logRingLines        = 2000     // lines kept in memory per app
	maxLogLine          = 16 << 10 // longer lines are cut
	logRotateBytes      = 10 << 20 // app.log is rotated at this size
	logFiles            = 3        // app.log, app.log.1, app.log.2
	logRateLimit        = 2000     // lines per second per app; more are dropped and counted
	logSubBuffer        = 256      // lines a subscriber may lag behind before lines are dropped for it
	maxLogStreams       = 8        // live log streams in the instance (as the analytics live stream)
	maxLogStreamsPerKey = 3        // live log streams per principal
	logTailBytes        = 1 << 20  // Load reads at most this much of the end of app.log into the ring
)

var (
	// ErrTooManyStreams: Subscribe found the maximum number of live log streams, in total or for the key (429).
	ErrTooManyStreams = errors.New("too many live log streams")
	// ErrLogsClosed: Subscribe after Close (the server is stopping).
	ErrLogsClosed = errors.New("live log streams closed")
)

// Line is one line of app output. Stream is "stdout" or "stderr"; Instance is the instance that wrote it.
type Line struct {
	Time     time.Time `json:"time"`
	Stream   string    `json:"stream"`
	Instance string    `json:"instance"`
	Text     string    `json:"text"`
}

// LogStore keeps the output of every app: a ring of the newest 2000 lines in memory, the file
// <dirOf(app)>/app.log (rotated at 10 MiB, 3 files) and live subscribers. More than 2000 lines per second of one
// app are dropped; one note line tells how many.
type LogStore struct {
	dirOf func(appID string) string
	now   func() time.Time
	// rotateBytes and rateLimit (0 = off) are fields so the test can lower them.
	rotateBytes int64
	rateLimit   int

	mu   sync.Mutex
	apps map[string]*appLog

	// streamsMu guards the live stream counters (Ruling 21). Order: streamsMu → appLog.mu; s.mu is never held with it.
	streamsMu sync.Mutex
	streams   int
	perKey    map[string]int
	closed    bool
}

type appLog struct {
	mu   sync.Mutex
	ring []Line // circular once full; next is the oldest entry then
	next int

	file         *os.File
	size         int64
	openFailedAt time.Time

	second  int64 // unix second of the rate window
	count   int   // lines stored in that second
	dropped int   // lines dropped since the last note

	subs    map[chan Line]*logSub // channel → its live stream
	removed bool                  // Remove was called: writers still running store nothing
}

// logSub is one live stream: the caller's key and the lines it missed because it read too slowly.
type logSub struct {
	key     string
	dropped int
}

// NewLogStore returns a store that writes the log files of an app into dirOf(appID) (the folder must exist).
func NewLogStore(dirOf func(appID string) string, now func() time.Time) *LogStore {
	return &LogStore{dirOf: dirOf, now: now, rotateBytes: logRotateBytes, rateLimit: logRateLimit, apps: map[string]*appLog{},
		perKey: map[string]int{}}
}

func (s *LogStore) app(appID string, create bool) *appLog {
	s.mu.Lock()
	defer s.mu.Unlock()
	al := s.apps[appID]
	if al == nil && create {
		al = &appLog{subs: map[chan Line]*logSub{}}
		s.apps[appID] = al
	}
	return al
}

// Writer returns a writer for one output stream ("stdout" or "stderr") of one instance. It splits the output into
// lines, cuts lines at 16 KiB and drops the launcher's status line (the first stderr line starting with
// sandbox.StatusPrefix, unless it reports an error). Close stores a last line without a line break. A writer is used
// by one goroutine.
func (s *LogStore) Writer(appID, instance, stream string) io.WriteCloser {
	return &lineWriter{s: s, al: s.app(appID, true), appID: appID, instance: instance, stream: stream, first: true}
}

// Tail returns up to n of the newest lines (oldest first), only of stream when it is not empty and only lines not
// older than since when since is not zero.
func (s *LogStore) Tail(appID string, n int, stream string, since time.Time) []Line {
	al := s.app(appID, false)
	if al == nil || n <= 0 {
		return nil
	}
	al.mu.Lock()
	defer al.mu.Unlock()
	var out []Line
	for i := len(al.ring) - 1; i >= 0 && len(out) < n; i-- {
		l := al.ring[(al.next+i)%len(al.ring)]
		if (stream != "" && l.Stream != stream) || (!since.IsZero() && l.Time.Before(since)) {
			continue
		}
		out = append(out, l)
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

// Subscribe returns a channel with every new line of the app until cancel is called (cancel closes it); key is the
// caller (user or token). At most 8 live streams exist in total and 3 per key (ErrTooManyStreams); after Close it
// returns ErrLogsClosed. A subscriber more than 256 lines behind misses lines (TakeDropped counts them).
func (s *LogStore) Subscribe(appID, key string) (<-chan Line, func(), error) {
	al := s.app(appID, true)
	s.streamsMu.Lock()
	defer s.streamsMu.Unlock()
	if s.closed {
		return nil, nil, ErrLogsClosed
	}
	if s.streams >= maxLogStreams || s.perKey[key] >= maxLogStreamsPerKey {
		return nil, nil, ErrTooManyStreams
	}
	ch := make(chan Line, logSubBuffer)
	al.mu.Lock()
	defer al.mu.Unlock()
	if al.removed { // the app was deleted meanwhile: the stream ends at once
		close(ch)
		return ch, func() {}, nil
	}
	s.streams++
	s.perKey[key]++
	al.subs[ch] = &logSub{key: key}
	var once sync.Once
	return ch, func() {
		once.Do(func() {
			al.mu.Lock()
			sub, ok := al.subs[ch]
			if ok { // else Remove or Close closed it already
				delete(al.subs, ch)
				close(ch)
			}
			al.mu.Unlock()
			if ok {
				s.release([]string{sub.key})
			}
		})
	}, nil
}

// TakeDropped returns how many lines the live stream c of the app missed since the last call (it read more than 256
// lines too slowly) and resets the count.
func (s *LogStore) TakeDropped(appID string, c <-chan Line) int {
	al := s.app(appID, false)
	if al == nil {
		return 0
	}
	al.mu.Lock()
	defer al.mu.Unlock()
	for ch, sub := range al.subs {
		if (<-chan Line)(ch) == c {
			n := sub.dropped
			sub.dropped = 0
			return n
		}
	}
	return 0
}

// release gives back the live stream slots of keys (streams that were closed).
func (s *LogStore) release(keys []string) {
	s.streamsMu.Lock()
	defer s.streamsMu.Unlock()
	for _, k := range keys {
		s.streams--
		if s.perKey[k]--; s.perKey[k] <= 0 {
			delete(s.perKey, k)
		}
	}
}

// closeSubs closes every live stream of al and returns their keys.
func (al *appLog) closeSubs() []string {
	al.mu.Lock()
	defer al.mu.Unlock()
	return al.closeSubsLocked()
}

// closeSubsLocked is closeSubs with al.mu held.
func (al *appLog) closeSubsLocked() []string {
	keys := make([]string, 0, len(al.subs))
	for ch, sub := range al.subs {
		delete(al.subs, ch)
		close(ch)
		keys = append(keys, sub.key)
	}
	return keys
}

// Close ends every live stream (the server is stopping: Shutdown does not cancel running requests); later Subscribe
// calls return ErrLogsClosed. It is idempotent.
func (s *LogStore) Close() {
	s.streamsMu.Lock()
	s.closed = true
	s.streamsMu.Unlock()
	s.mu.Lock()
	all := make([]*appLog, 0, len(s.apps))
	for _, al := range s.apps {
		all = append(all, al)
	}
	s.mu.Unlock()
	for _, al := range all {
		s.release(al.closeSubs())
	}
}

// Remove forgets a deleted app: its lines, its open app.log and its subscribers (their channels are closed). Writers
// still running store nothing more.
func (s *LogStore) Remove(appID string) {
	s.mu.Lock()
	al := s.apps[appID]
	delete(s.apps, appID)
	s.mu.Unlock()
	if al == nil {
		return
	}
	// One section: a Subscribe that got al before the delete either is closed here or sees removed.
	al.mu.Lock()
	al.removed, al.ring = true, nil
	keys := al.closeSubsLocked()
	if al.file != nil {
		al.file.Close()
		al.file = nil
	}
	al.mu.Unlock()
	s.release(keys)
}

// LoadTail fills the empty ring of an app with the newest lines of its app.log (at most the last 1 MiB), so the log
// is not empty after a restart of npme. Lines it cannot parse are skipped; a missing file is no error.
func (s *LogStore) LoadTail(appID string) {
	f, err := os.Open(logPath(s.dirOf(appID), 0))
	if err != nil {
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return
	}
	off := max(fi.Size()-logTailBytes, 0)
	b, err := io.ReadAll(io.NewSectionReader(f, off, fi.Size()-off))
	if err != nil {
		return
	}
	if off > 0 { // the first line is cut
		if i := bytes.IndexByte(b, '\n'); i >= 0 {
			b = b[i+1:]
		}
	}
	var lines []Line
	for raw := range bytes.SplitSeq(b, []byte("\n")) {
		ts, rest, ok1 := strings.Cut(string(raw), " ")
		stream, rest, ok2 := strings.Cut(rest, " ")
		inst, text, ok3 := strings.Cut(rest, " ")
		t, err := time.Parse(time.RFC3339Nano, ts)
		if !ok1 || !ok2 || !ok3 || err != nil || (stream != "stdout" && stream != "stderr") {
			continue
		}
		lines = append(lines, Line{Time: t, Stream: stream, Instance: inst, Text: text})
	}
	lines = lines[max(len(lines)-logRingLines, 0):]
	al := s.app(appID, true)
	al.mu.Lock()
	defer al.mu.Unlock()
	if len(al.ring) == 0 && !al.removed {
		al.ring, al.next = lines, 0 // oldest first: with a full ring, index 0 is the oldest entry
	}
}

// add stores one line of output, subject to the rate limit.
func (s *LogStore) add(al *appLog, appID, instance, stream, text string) {
	now := s.now()
	al.mu.Lock()
	defer al.mu.Unlock()
	if sec := now.Unix(); sec != al.second {
		s.flushDrops(al, appID, instance, now)
		al.second, al.count = sec, 0
	}
	if s.rateLimit > 0 && al.count >= s.rateLimit {
		al.dropped++
		return
	}
	al.count++
	s.store(al, appID, Line{Time: now, Stream: stream, Instance: instance, Text: text})
}

// flushDrops stores the note about dropped lines, if any. Called with al.mu held.
func (s *LogStore) flushDrops(al *appLog, appID, instance string, now time.Time) {
	if al.dropped == 0 {
		return
	}
	text := fmt.Sprintf("npme: dropped %d lines (more than %d lines per second)", al.dropped, s.rateLimit)
	al.dropped = 0
	s.store(al, appID, Line{Time: now, Stream: "stderr", Instance: instance, Text: text})
}

// store puts l into the ring, the file and the subscribers. Called with al.mu held.
func (s *LogStore) store(al *appLog, appID string, l Line) {
	if al.removed {
		return
	}
	if len(al.ring) < logRingLines {
		al.ring = append(al.ring, l)
	} else {
		al.ring[al.next] = l
		al.next = (al.next + 1) % logRingLines
	}
	s.writeFile(al, appID, l)
	for ch, sub := range al.subs {
		select {
		case ch <- l:
		default:
			sub.dropped++
		}
	}
}

// writeFile appends l to app.log as "<RFC 3339 ms> <stream> <instance> <text>". Log output never fails the app: a
// folder that cannot be written is tried again after a second.
func (s *LogStore) writeFile(al *appLog, appID string, l Line) {
	dir := s.dirOf(appID)
	if al.file == nil {
		if !al.openFailedAt.IsZero() && l.Time.Sub(al.openFailedAt) < time.Second {
			return
		}
		if err := al.open(dir); err != nil {
			al.openFailedAt = l.Time
			return
		}
	}
	rec := l.Time.UTC().Format("2006-01-02T15:04:05.000Z07:00") + " " + l.Stream + " " + l.Instance + " " + l.Text + "\n"
	if al.size > 0 && al.size+int64(len(rec)) > s.rotateBytes {
		al.file.Close()
		al.file = nil
		for i := logFiles - 1; i >= 1; i-- {
			_ = os.Rename(logPath(dir, i-1), logPath(dir, i))
		}
		if err := al.open(dir); err != nil {
			al.openFailedAt = l.Time
			return
		}
	}
	n, _ := al.file.WriteString(rec)
	al.size += int64(n)
}

func (al *appLog) open(dir string) error {
	f, err := os.OpenFile(logPath(dir, 0), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	al.file, al.size, al.openFailedAt = f, fi.Size(), time.Time{}
	return nil
}

// logPath is app.log for i = 0, else app.log.<i>.
func logPath(dir string, i int) string {
	if i == 0 {
		return filepath.Join(dir, "app.log")
	}
	return filepath.Join(dir, fmt.Sprintf("app.log.%d", i))
}

type lineWriter struct {
	s                       *LogStore
	al                      *appLog
	appID, instance, stream string
	buf                     []byte
	cut                     bool // the current line is longer than maxLogLine: the rest up to '\n' is dropped
	first                   bool
}

func (w *lineWriter) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		i := bytes.IndexByte(p, '\n')
		chunk := p
		if i >= 0 {
			chunk = p[:i]
		}
		if !w.cut {
			if room := maxLogLine - len(w.buf); len(chunk) > room {
				w.buf = append(w.buf, chunk[:room]...)
				w.cut = true
			} else {
				w.buf = append(w.buf, chunk...)
			}
		}
		if i < 0 {
			break
		}
		w.emit()
		p = p[i+1:]
	}
	return n, nil
}

// Close stores the last line (if any) and the note about dropped lines.
func (w *lineWriter) Close() error {
	if len(w.buf) > 0 || w.cut {
		w.emit()
	}
	w.al.mu.Lock()
	w.s.flushDrops(w.al, w.appID, w.instance, w.s.now())
	w.al.mu.Unlock()
	return nil
}

func (w *lineWriter) emit() {
	b := bytes.TrimSuffix(w.buf, []byte("\r"))
	if w.cut {
		b = cutRune(b)
	}
	text := string(b)
	w.buf, w.cut = w.buf[:0], false
	if w.first {
		w.first = false
		if w.stream == "stderr" && strings.HasPrefix(text, sandbox.StatusPrefix) && !strings.HasPrefix(text, sandbox.StatusPrefix+"error:") {
			return
		}
	}
	w.s.add(w.al, w.appID, w.instance, w.stream, text)
}

// cutRune drops an incomplete UTF-8 sequence at the end of b (left by the 16 KiB cut).
func cutRune(b []byte) []byte {
	for i := len(b) - 1; i >= 0 && i >= len(b)-utf8.UTFMax; i-- {
		if utf8.RuneStart(b[i]) {
			if !utf8.FullRune(b[i:]) {
				return b[:i]
			}
			break
		}
	}
	return b
}
