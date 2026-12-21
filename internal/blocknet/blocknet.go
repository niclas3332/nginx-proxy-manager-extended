// Package blocknet keeps the file of blocked address ranges that nginx reads as geo $npme_block_net (P18 g3a #6).
// Single addresses use marker files (no reload); a range cannot, so every range block lives in this file and a change
// needs an nginx reload. Changes are batched and checked every 10 s: a manual change (SetNow) is applied at the next
// check, a new range once a minute passed since the last reload, a change that only removes ranges once 5 minutes
// passed. Every reload ends the long-lived connections (WebSocket, SSE) of the old workers after
// worker_shutdown_timeout, so automatic blocks and CrowdSec syncs must not reload often.
package blocknet

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/nginxuser"
)

// Sources of ranges.
const (
	SourceScanner  = "scanner"
	SourceCrowdSec = "crowdsec"
)

// Var is the nginx variable the file defines: the source of the range that holds the client address (scanner or
// crowdsec; the block source of the access log), else 0.
const Var = "npme_block_net"

// Batch timing of writes and reloads: the file is checked every Every; a manual change is applied at the next check,
// a change that adds a range once MinGap passed since the last reload, a change that only removes ranges once
// ShrinkGap passed.
const (
	Every     = 10 * time.Second
	MinGap    = time.Minute
	ShrinkGap = 5 * time.Minute
)

// Sink takes the current ranges of one source. Set and SetNow must not block.
type Sink interface {
	Set(source string, prefixes []netip.Prefix)
	// SetNow is Set for a manual change of an admin: it is applied at the next check, without the reload gap.
	SetNow(source string, prefixes []netip.Prefix)
}

// File is the range file. The zero value is not usable; use New.
type File struct {
	path   string
	name   string       // the geo variable (Var, or the name given to NewVar)
	one    bool         // every range has the value 1 instead of its source (NewVar)
	reload func() error // nil: only write
	log    *slog.Logger
	wake   chan struct{}

	mu      sync.Mutex
	sets    map[string][]netip.Prefix
	kept    map[string][]netip.Prefix // read by Load from the file of the last run
	dirty   bool
	grew    bool // a range was added since the last write
	urgent  bool // a manual change (SetNow) since the last write
	written bool
}

// New returns a file at path (absolute). reload is called after a write once nginx runs (nil = never).
func New(path string, reload func() error, log *slog.Logger) *File {
	return NewVar(path, Var, reload, log)
}

// NewVar is New for a geo file of another variable name whose ranges all have the value 1 (default 0), such as the
// addresses that are never rate limited (npme_rl_exempt). Sources still keep their own sections.
func NewVar(path, name string, reload func() error, log *slog.Logger) *File {
	if log == nil {
		log = slog.Default()
	}
	return &File{path: path, name: name, one: name != Var, reload: reload, log: log, wake: make(chan struct{}, 1),
		sets: map[string][]netip.Prefix{}, kept: map[string][]netip.Prefix{}}
}

// Path returns the file path.
func (f *File) Path() string { return f.path }

// Load reads the ranges of the last run (Kept) and writes a valid file, so nginx can start. Every source starts with
// the ranges it had: a source that must not keep them (the scanner, CrowdSec while off) sets its own before Flush.
func (f *File) Load() error {
	if !filepath.IsAbs(f.path) {
		return errors.New("blocknet: the file path must be absolute")
	}
	if err := os.MkdirAll(filepath.Dir(f.path), 0o700); err != nil {
		return err
	}
	kept, err := read(f.path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		f.log.Warn("blocknet: the range file of the last run cannot be read; it is written again", "error", err)
	}
	f.mu.Lock()
	f.kept = kept
	for src, l := range kept {
		f.sets[src] = l
	}
	f.dirty = true
	f.mu.Unlock()
	return f.Flush()
}

// Kept returns the ranges of source the file of the last run held.
func (f *File) Kept(source string) []netip.Prefix {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.kept[source])
}

// Set replaces the ranges of source; the file follows after the reload gap (see Run). It never blocks.
func (f *File) Set(source string, prefixes []netip.Prefix) { f.set(source, prefixes, false) }

// SetNow replaces the ranges of source; the file follows within Every. It never blocks.
func (f *File) SetNow(source string, prefixes []netip.Prefix) { f.set(source, prefixes, true) }

func (f *File) set(source string, prefixes []netip.Prefix, urgent bool) {
	l := make([]netip.Prefix, 0, len(prefixes))
	for _, p := range prefixes {
		if p.IsValid() {
			l = append(l, p.Masked())
		}
	}
	slices.SortFunc(l, comparePrefix)
	l = slices.Compact(l)
	f.mu.Lock()
	if old := f.sets[source]; !slices.Equal(old, l) {
		for _, p := range l {
			if _, ok := slices.BinarySearchFunc(old, p, comparePrefix); !ok {
				f.grew = true
				break
			}
		}
		f.sets[source] = l
		f.dirty = true
		f.urgent = f.urgent || urgent
	}
	f.mu.Unlock()
}

// Ranges returns the current ranges of every source (for checks).
func (f *File) Ranges() []netip.Prefix {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []netip.Prefix
	for _, l := range f.sets {
		out = append(out, l...)
	}
	return out
}

func comparePrefix(a, b netip.Prefix) int {
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c
	}
	return a.Bits() - b.Bits()
}

// Flush writes the file now when it changed, without a reload. It reports whether it wrote.
func (f *File) Flush() error {
	_, err := f.flush()
	return err
}

func (f *File) flush() (bool, error) {
	f.mu.Lock()
	if !f.dirty {
		f.mu.Unlock()
		return false, nil
	}
	b := render(f.name, f.one, f.sets)
	grew, urgent := f.grew, f.urgent
	f.dirty, f.grew, f.urgent = false, false, false
	f.mu.Unlock()
	if err := writeAtomic(f.path, b); err != nil {
		f.mu.Lock()
		f.dirty = true
		f.grew = f.grew || grew
		f.urgent = f.urgent || urgent
		f.mu.Unlock()
		return false, err
	}
	return true, nil
}

// due reports whether a pending change may be written now, last being the time of the last reload (zero: none yet).
func (f *File) due(now, last time.Time) bool {
	f.mu.Lock()
	dirty, grew, urgent := f.dirty, f.grew, f.urgent
	f.mu.Unlock()
	if !dirty {
		return false
	}
	if urgent {
		return true
	}
	gap := ShrinkGap
	if grew {
		gap = MinGap
	}
	return last.IsZero() || now.Sub(last) >= gap
}

// Run writes the file and reloads nginx until ctx ends: checked every Every; a manual change at the next check, else
// at most once per MinGap for a new range and once per ShrinkGap for a change that only removes ranges.
func (f *File) Run(ctx context.Context) {
	t := time.NewTicker(Every)
	defer t.Stop()
	var last time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			if !f.due(now, last) {
				continue
			}
			last = now
		}
		wrote, err := f.flush()
		if err != nil {
			f.log.Error("blocknet: writing the range file failed; range blocks are not updated", "file", f.path, "error", err)
			continue
		}
		if wrote && f.reload != nil {
			if err := f.reload(); err != nil {
				f.log.Warn("blocknet: nginx reload for the range blocks failed", "error", err)
			}
		}
	}
}

// render writes the geo block of variable name: every source in its own section (sorted by name), a range only once
// with its source as value, or 1 with one (a range of both sources is written under the first name, crowdsec).
func render(name string, one bool, sets map[string][]netip.Prefix) []byte {
	var b bytes.Buffer
	b.WriteString("# Generated by npme. Do not edit.\ngeo $" + name + " {\n    default 0;\n")
	names := make([]string, 0, len(sets))
	for n := range sets {
		names = append(names, n)
	}
	slices.Sort(names)
	seen := map[netip.Prefix]bool{}
	for _, n := range names {
		fmt.Fprintf(&b, "    # source %s\n", n)
		for _, p := range sets[n] {
			if seen[p] {
				continue
			}
			seen[p] = true
			v := n
			if one {
				v = "1"
			}
			fmt.Fprintf(&b, "    %s %s;\n", p, v)
		}
	}
	b.WriteString("}\n")
	return b.Bytes()
}

// read parses a file written by render; the value of a range is its source or 1 (files before the source values).
func read(path string) (map[string][]netip.Prefix, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return map[string][]netip.Prefix{}, err
	}
	out := map[string][]netip.Prefix{}
	src := ""
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if s, ok := strings.CutPrefix(line, "# source "); ok {
			src = s
			continue
		}
		v, ok := strings.CutSuffix(line, ";")
		if !ok || src == "" {
			continue
		}
		v, val, ok := strings.Cut(v, " ")
		if !ok || (val != "1" && val != src) {
			continue
		}
		if p, err := netip.ParsePrefix(v); err == nil {
			out[src] = append(out[src], p.Masked())
		}
	}
	return out, sc.Err()
}

func writeAtomic(path string, b []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	// apps mode: the nginx master runs as the nginx user and reads the file through the nginx group (0640)
	if err := nginxuser.Grant(tmp, nginxuser.ReadFile); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
