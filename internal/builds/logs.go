package builds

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
)

// Log limits of Ruling 14.
const (
	logRingLines    = 1000     // lines kept in memory per running build, and the backlog size
	maxLogLine      = 16 << 10 // longer lines are cut
	maxLogFile      = 5 << 20  // a log file stops growing here
	logSubBuffer    = 256      // events a subscriber may lag behind before lines are dropped for it
	maxLogStreams   = 8        // live log streams in the instance
	maxStreamsOfKey = 3        // live log streams per principal
)

// ErrTooManyStreams: Subscribe found the maximum number of live log streams, in total or for the key (429).
var ErrTooManyStreams = errors.New("too many live log streams")

// LogLine is one line of a build log. Stream is "out" (stdout and stderr merged) or "npme" (notes of the builder).
type LogLine struct {
	Time   time.Time
	Stage  Stage
	Stream string
	Text   string
}

// LogEvent is one item of a live stream: a line, a stage change, the end of the build, or a count of lines the
// subscriber missed because it read too slowly.
type LogEvent struct {
	Line    *LogLine
	Stage   Stage
	Done    Status
	Dropped int
}

// LogStore keeps the logs of builds: one file <dir>/<build id>.log per build (0600, lines
// "<RFC 3339 ms> <stage> <out|npme> <text>"), a ring of the newest 1000 lines of every running build and the live
// subscribers.
type LogStore struct {
	dir string
	now func() time.Time
	// maxFile is a field so the test can lower it.
	maxFile int64

	mu   sync.Mutex
	open map[string]*BuildLog

	streamsMu sync.Mutex
	streams   int
	perKey    map[string]int
	closed    bool // Close ran: no new live stream
}

// NewLogStore returns a LogStore that keeps its files in dir (created on the first Open).
func NewLogStore(dir string, now func() time.Time) *LogStore {
	if now == nil {
		now = time.Now
	}
	return &LogStore{dir: dir, now: now, maxFile: maxLogFile, open: map[string]*BuildLog{}, perKey: map[string]int{}}
}

func (l *LogStore) path(buildID string) string { return filepath.Join(l.dir, buildID+".log") }

type logSub struct {
	ch      chan LogEvent
	key     string
	dropped int
}

// BuildLog is the log of one running build.
type BuildLog struct {
	store *LogStore
	id    string
	sc    *Scrubber

	mu        sync.Mutex
	ring      []LogLine // circular once full; next is the oldest entry then
	next      int
	file      *os.File
	size      int64
	truncated bool
	skipped   int // lines counted but not written after the file limit
	stage     Stage
	subs      map[*logSub]struct{}
	closed    bool
}

// Open starts the log of a running build. Opening a build that is already open returns the same log.
func (l *LogStore) Open(buildID string, sc *Scrubber) *BuildLog {
	l.mu.Lock()
	defer l.mu.Unlock()
	if b, ok := l.open[buildID]; ok {
		return b
	}
	b := &BuildLog{store: l, id: buildID, sc: sc, subs: map[*logSub]struct{}{}}
	if err := os.MkdirAll(l.dir, 0o700); err == nil {
		// A failing file leaves the log in memory only.
		if f, err := os.OpenFile(l.path(buildID), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
			b.file = f
			if fi, err := f.Stat(); err == nil {
				b.size = fi.Size()
			}
		}
	}
	l.open[buildID] = b
	return b
}

// Note writes a line of the builder itself (stream "npme"); the text is scrubbed.
func (b *BuildLog) Note(stage Stage, format string, args ...any) {
	b.add(stage, "npme", fmt.Sprintf(format, args...))
}

// Writer returns a writer that splits what it gets into lines, scrubs them, cuts them at 16 KiB and logs them under
// stage and stream. A partial last line is logged on Close.
func (b *BuildLog) Writer(stage Stage, stream string) io.WriteCloser {
	return &lineWriter{b: b, stage: stage, stream: stream}
}

type lineWriter struct {
	b      *BuildLog
	stage  Stage
	stream string
	mu     sync.Mutex
	buf    []byte
	skip   bool // the rest of an over-long line is discarded up to the next newline
}

func (w *lineWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := len(p)
	for len(p) > 0 {
		i := bytes.IndexByte(p, '\n')
		if i < 0 {
			if !w.skip {
				w.buf = append(w.buf, p...)
				// Kept past the cut by the scrub margin: a secret across the cut is scrubbed whole, then cut.
				if len(w.buf) > maxLogLine+w.b.sc.margin() {
					w.emit()
					w.skip = true
				}
			}
			break
		}
		if !w.skip {
			w.buf = append(w.buf, p[:i]...)
			w.emit()
		}
		w.skip = false
		p = p[i+1:]
	}
	return n, nil
}

func (w *lineWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.buf) > 0 {
		w.emit()
	}
	return nil
}

// emit logs the buffered line, scrubbed first and then cut to 16 KiB on a character boundary, and empties the
// buffer.
func (w *lineWriter) emit() {
	text := []byte(w.b.sc.Scrub(strings.ToValidUTF8(string(w.buf), "\uFFFD")))
	w.buf = w.buf[:0]
	if len(text) > maxLogLine {
		text = text[:maxLogLine]
		for len(text) > 0 && !utf8.Valid(text) {
			text = text[:len(text)-1]
		}
	}
	w.b.add(w.stage, w.stream, strings.TrimSuffix(string(text), "\r"))
}

// add scrubs one line, stores it in the ring and the file and hands it to the subscribers.
func (b *BuildLog) add(stage Stage, stream, text string) {
	text = b.sc.Scrub(strings.ToValidUTF8(text, "�"))
	text = strings.NewReplacer("\n", " ", "\r", " ").Replace(text)
	line := LogLine{Time: b.store.now(), Stage: stage, Stream: stream, Text: text}

	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return
	}
	if len(b.ring) < logRingLines {
		b.ring = append(b.ring, line)
	} else {
		b.ring[b.next] = line
		b.next = (b.next + 1) % logRingLines
	}
	b.writeFile(line)
	if stage != b.stage {
		b.stage = stage
		b.send(LogEvent{Stage: stage})
	}
	b.send(LogEvent{Line: &line})
}

// writeFile appends the line; at the file limit one "log truncated" line is written and later lines are counted.
func (b *BuildLog) writeFile(line LogLine) {
	if b.file == nil {
		return
	}
	if b.truncated {
		b.skipped++
		return
	}
	data := formatLine(line)
	if b.size+int64(len(data)) > b.store.maxFile {
		b.truncated = true
		b.skipped++
		data = formatLine(LogLine{Time: line.Time, Stage: line.Stage, Stream: "npme", Text: "log truncated at " + sizeText(b.store.maxFile)})
	}
	if n, err := b.file.Write(data); err == nil || n > 0 {
		b.size += int64(n)
	}
}

func sizeText(n int64) string {
	switch {
	case n >= 1<<20 && n%(1<<20) == 0:
		return fmt.Sprintf("%d MiB", n>>20)
	case n >= 1<<10 && n%(1<<10) == 0:
		return fmt.Sprintf("%d KiB", n>>10)
	}
	return fmt.Sprintf("%d bytes", n)
}

func formatLine(l LogLine) []byte {
	return []byte(l.Time.UTC().Format("2006-01-02T15:04:05.000Z07:00") + " " + string(l.Stage) + " " + l.Stream + " " + l.Text + "\n")
}

// parseLine reads a file line back; a line it cannot read becomes a plain "out" line.
func parseLine(s string) LogLine {
	parts := strings.SplitN(s, " ", 4)
	if len(parts) == 4 {
		if t, err := time.Parse("2006-01-02T15:04:05.000Z07:00", parts[0]); err == nil {
			return LogLine{Time: t, Stage: Stage(parts[1]), Stream: parts[2], Text: parts[3]}
		}
	}
	return LogLine{Stream: "out", Text: s}
}

// send gives the event to every subscriber without blocking; a full subscriber counts the miss and learns of it
// with the next event it can take. Callers hold b.mu.
func (b *BuildLog) send(ev LogEvent) {
	for s := range b.subs {
		if s.dropped > 0 {
			select {
			case s.ch <- LogEvent{Dropped: s.dropped}:
				s.dropped = 0
			default:
			}
		}
		select {
		case s.ch <- ev:
		default:
			s.dropped++
		}
	}
}

// Close ends the log: subscribers get the final status and their channels are closed. It returns the size of the
// log file. Writers must be closed before.
func (b *BuildLog) Close(status Status) int64 {
	b.mu.Lock()
	if b.closed {
		defer b.mu.Unlock()
		return b.size
	}
	b.closed = true
	if b.skipped > 1 && b.file != nil {
		// The first skipped line is the one that triggered the truncation note; the rest are counted here.
		if n, err := b.file.Write(formatLine(LogLine{Time: b.store.now(), Stage: b.stage, Stream: "npme", Text: fmt.Sprintf("%d more lines not stored", b.skipped-1)})); err == nil {
			b.size += int64(n)
		}
	}
	for s := range b.subs {
		finish(s, status)
		close(s.ch)
	}
	b.subs = nil
	if b.file != nil {
		_ = b.file.Close()
		b.file = nil
	}
	size := b.size
	b.mu.Unlock()

	b.store.mu.Lock()
	if b.store.open[b.id] == b {
		delete(b.store.open, b.id)
	}
	b.store.mu.Unlock()
	return size
}

// finish delivers the missed-lines count and the final status, making room by dropping the oldest events.
func finish(s *logSub, status Status) {
	for _, ev := range []LogEvent{{Dropped: s.dropped}, {Done: status}} {
		if ev.Dropped == 0 && ev.Done == "" {
			continue
		}
		for {
			select {
			case s.ch <- ev:
			default:
				select {
				case <-s.ch:
					if ev.Done == "" {
						ev.Dropped++
					} else {
						s.dropped++
					}
					continue
				default:
				}
			}
			break
		}
	}
}

// Subscribe returns the backlog (the ring of a running build, else the last 1000 lines of the file) and a channel
// of the live events (buffer 256, missed lines are counted in a Dropped event). A finished build gets a closed
// channel. key is the caller (principal): at most 8 live streams exist in total and 3 per key (ErrTooManyStreams).
// cancel must be called when the caller is done.
func (l *LogStore) Subscribe(buildID, key string) (backlog []LogLine, ch <-chan LogEvent, cancel func(), err error) {
	l.mu.Lock()
	b := l.open[buildID]
	l.mu.Unlock()
	if b == nil {
		text, _, err := l.Tail(buildID, logRingLines)
		if err != nil {
			return nil, nil, nil, err
		}
		for _, s := range strings.Split(text, "\n") {
			if s != "" {
				backlog = append(backlog, parseLine(s))
			}
		}
		done := make(chan LogEvent)
		close(done)
		return backlog, done, func() {}, nil
	}

	l.streamsMu.Lock()
	if l.closed {
		// Shutting down: the backlog of the ring and no live events.
		l.streamsMu.Unlock()
		b.mu.Lock()
		backlog = append(backlog, b.ring[b.next:]...)
		backlog = append(backlog, b.ring[:b.next]...)
		b.mu.Unlock()
		done := make(chan LogEvent)
		close(done)
		return backlog, done, func() {}, nil
	}
	if l.streams >= maxLogStreams || l.perKey[key] >= maxStreamsOfKey {
		l.streamsMu.Unlock()
		return nil, nil, nil, ErrTooManyStreams
	}
	l.streams++
	l.perKey[key]++
	l.streamsMu.Unlock()

	sub := &logSub{ch: make(chan LogEvent, logSubBuffer), key: key}
	b.mu.Lock()
	l.streamsMu.Lock()
	storeClosed := l.closed // Close sets it before it takes b.mu: a later Close sees this subscriber
	l.streamsMu.Unlock()
	if b.closed || storeClosed {
		// Closed between the lookup and now: the file has everything; or the store closed: the backlog only.
		b.mu.Unlock()
		l.release(key)
		return l.Subscribe(buildID, key)
	}
	backlog = append(backlog, b.ring[b.next:]...)
	backlog = append(backlog, b.ring[:b.next]...)
	b.subs[sub] = struct{}{}
	b.mu.Unlock()

	var once sync.Once
	cancel = func() {
		once.Do(func() {
			b.mu.Lock()
			delete(b.subs, sub) // after Close subs is nil; deleting from a nil map is fine
			b.mu.Unlock()
			l.release(key)
		})
	}
	return backlog, sub.ch, cancel, nil
}

// Close ends every live stream: their channels close without a final status (http.Server.Shutdown waits for
// running requests and would wait for a stream until its timeout). Later Subscribe calls get no live events. The
// logs themselves keep working.
func (l *LogStore) Close() {
	l.streamsMu.Lock()
	l.closed = true
	l.streamsMu.Unlock()
	l.mu.Lock()
	open := make([]*BuildLog, 0, len(l.open))
	for _, b := range l.open {
		open = append(open, b)
	}
	l.mu.Unlock()
	for _, b := range open {
		b.mu.Lock()
		subs := b.subs
		if !b.closed {
			b.subs = map[*logSub]struct{}{}
		}
		b.mu.Unlock()
		for sub := range subs {
			close(sub.ch) // the subscription's cancel only removes it from b.subs and releases its count
		}
	}
}

func (l *LogStore) release(key string) {
	l.streamsMu.Lock()
	l.streams--
	if l.perKey[key]--; l.perKey[key] <= 0 {
		delete(l.perKey, key)
	}
	l.streamsMu.Unlock()
}

// Tail returns the last lines of a build log as file lines ("<time> <stage> <stream> <text>"), and whether
// older lines exist. A missing log is os.ErrNotExist.
func (l *LogStore) Tail(buildID string, lines int) (text string, truncated bool, err error) {
	f, err := os.Open(l.path(buildID))
	if err != nil {
		return "", false, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return "", false, err
	}
	// The file is capped at maxFile (plus one note), so reading it whole is bounded.
	data, err := io.ReadAll(io.LimitReader(f, fi.Size()))
	if err != nil {
		return "", false, err
	}
	all := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(data) == 0 {
		return "", false, nil
	}
	if lines > 0 && len(all) > lines {
		all, truncated = all[len(all)-lines:], true
	}
	return strings.Join(all, "\n"), truncated, nil
}

// Remove deletes the logs of the given builds; a log of a running build stops writing to its file.
func (l *LogStore) Remove(buildIDs ...string) {
	for _, id := range buildIDs {
		l.mu.Lock()
		b := l.open[id]
		l.mu.Unlock()
		if b != nil {
			b.mu.Lock()
			if b.file != nil {
				_ = b.file.Close()
				b.file = nil
			}
			b.mu.Unlock()
		}
		_ = os.Remove(l.path(id))
	}
}
