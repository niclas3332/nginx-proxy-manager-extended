package crowdsec

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
)

// Access log file for CrowdSec log acquisition (P18 g3a #3): every request as one line in the format the
// crowdsecurity/nginx-logs parser reads (the NPM form: the host name, then nginx's combined format with the real
// client address):
//
//	<host> <client ip> - - [18/Dec/2026:10:00:00 +0000] "GET /path?q HTTP/1.1" 404 153 "<referer>" "<user agent>"
//
// The file is rotated at 50 MiB; access.log.1 and access.log.2 are kept.

const (
	accessLogQueue  = 8192
	accessLogMax    = 50 << 20
	accessLogKeep   = 2 // rotated files besides access.log
	accessLogFlush  = time.Second
	accessLogTimeFm = "02/Jan/2006:15:04:05 -0700"
)

// AccessLog writes the access log file. Observe runs on the analytics pipeline worker and never blocks.
type AccessLog struct {
	path    string
	m       *metrics.Metrics
	log     *slog.Logger
	enabled atomic.Bool
	lines   chan string
}

// NewAccessLog returns the writer of path (absolute, <data>/logs/access.log); it is off until SetEnabled(true).
func NewAccessLog(path string, m *metrics.Metrics, log *slog.Logger) *AccessLog {
	if m == nil {
		m = metrics.New()
	}
	if log == nil {
		log = slog.Default()
	}
	return &AccessLog{path: path, m: m, log: log, lines: make(chan string, accessLogQueue)}
}

// Path returns the file path.
func (l *AccessLog) Path() string { return l.path }

// SetEnabled turns writing on or off (the file stays).
func (l *AccessLog) SetEnabled(on bool) {
	if l != nil {
		l.enabled.Store(on)
	}
}

// Observe queues the line of r while the file is on; a full queue drops it.
func (l *AccessLog) Observe(r *analytics.Request) {
	if !l.enabled.Load() {
		return
	}
	select {
	case l.lines <- FormatAccessLine(r):
	default:
		l.m.AccessLogFile("dropped", 1)
	}
}

// FormatAccessLine formats r as one line (with the trailing newline).
func FormatAccessLine(r *analytics.Request) string {
	var b strings.Builder
	if h := strings.ToLower(r.Domain); h != "" && hostRe(h) {
		b.WriteString(h)
		b.WriteByte(' ')
	}
	ip := "-"
	if r.IP.IsValid() {
		ip = r.IP.String()
	}
	uri := r.Path
	if r.Query != "" {
		uri += "?" + r.Query
	}
	if uri == "" {
		uri = "/"
	}
	method := r.Method
	if method == "" {
		method = "-"
	}
	proto := r.Proto
	if !strings.HasPrefix(proto, "HTTP/") {
		proto = "HTTP/1.0"
	}
	ts := time.UnixMilli(r.TS).UTC()
	fmt.Fprintf(&b, `%s - - [%s] "%s %s %s" %d %d "%s" "%s"`+"\n", ip, ts.Format(accessLogTimeFm), escapeLog(method),
		escapeLog(uri), escapeLog(proto), r.Status, max(r.BytesOut, 0), orDash(escapeLog(r.Referrer)), orDash(escapeLog(r.UA)))
	return b.String()
}

// hostRe reports whether h is a host name (letters, digits, dots, hyphens, underscores) the parser reads as a host.
func hostRe(h string) bool {
	if len(h) > 253 {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// escapeLog escapes like nginx's default log escaping: ", \ and bytes below 0x20 or above 0x7e become \xHH.
func escapeLog(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '"' || c == '\\' || c < 0x20 || c > 0x7e {
			fmt.Fprintf(&b, `\x%02X`, c)
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

// Run writes queued lines until ctx ends (then the queue is written out).
func (l *AccessLog) Run(ctx context.Context) {
	var (
		f    *os.File
		w    *bufio.Writer
		size int64
	)
	closeFile := func() {
		if f != nil {
			_ = w.Flush()
			_ = f.Close()
			f, w = nil, nil
		}
	}
	defer closeFile()
	open := func() bool {
		if err := os.MkdirAll(filepath.Dir(l.path), 0o750); err != nil {
			l.logErr("crowdsec: the access log folder cannot be created", err)
			return false
		}
		var err error
		f, err = os.OpenFile(l.path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o640)
		if err != nil {
			l.logErr("crowdsec: the access log file cannot be opened", err)
			f = nil
			return false
		}
		fi, err := f.Stat()
		if err == nil {
			size = fi.Size()
		}
		w = bufio.NewWriterSize(f, 64<<10)
		return true
	}
	write := func(line string) {
		if f == nil && !open() {
			l.m.AccessLogFile("dropped", 1)
			return
		}
		if size+int64(len(line)) > accessLogMax {
			closeFile()
			if err := rotate(l.path, accessLogKeep); err != nil {
				l.logErr("crowdsec: rotating the access log file failed", err)
			}
			if !open() {
				l.m.AccessLogFile("dropped", 1)
				return
			}
			size = 0
		}
		n, err := w.WriteString(line)
		size += int64(n)
		if err != nil {
			l.logErr("crowdsec: writing the access log file failed", err)
			closeFile()
			l.m.AccessLogFile("dropped", 1)
			return
		}
		l.m.AccessLogFile("written", 1)
	}
	tick := time.NewTicker(accessLogFlush)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			for {
				select {
				case line := <-l.lines:
					write(line)
				default:
					return
				}
			}
		case line := <-l.lines:
			write(line)
		case <-tick.C:
			if w != nil {
				if err := w.Flush(); err != nil {
					l.logErr("crowdsec: writing the access log file failed", err)
					closeFile()
				}
			}
			if !l.enabled.Load() {
				closeFile() // a turned-off file is not held open
			}
		}
	}
}

var lastAccessLogErr atomic.Int64

func (l *AccessLog) logErr(msg string, err error) {
	now := time.Now().UnixMilli()
	prev := lastAccessLogErr.Load()
	if (prev == 0 || now-prev >= time.Minute.Milliseconds()) && lastAccessLogErr.CompareAndSwap(prev, now) {
		l.log.Error(msg, "file", l.path, "error", err)
	}
}

// rotate moves path.N-1 → path.N … path → path.1, dropping path.keep.
func rotate(path string, keep int) error {
	var errs []error
	for i := keep; i >= 1; i-- {
		src := path
		if i > 1 {
			src = path + "." + strconv.Itoa(i-1)
		}
		if err := os.Rename(src, path+"."+strconv.Itoa(i)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
