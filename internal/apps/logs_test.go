package apps

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLogStore(t *testing.T) {
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	newStore := func(t *testing.T) (*LogStore, string) {
		dir := t.TempDir()
		return NewLogStore(func(string) string { return dir }, func() time.Time { return now }), dir
	}
	write := func(t *testing.T, w interface{ Write([]byte) (int, error) }, s string) {
		t.Helper()
		if _, err := w.Write([]byte(s)); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("ring keeps the newest 2000", func(t *testing.T) {
		s, _ := newStore(t)
		s.rateLimit = 0 // off: this case is about the ring
		w := s.Writer("a1", "i1", "stdout")
		for i := range 2500 {
			write(t, w, fmt.Sprintf("line %d\n", i))
		}
		w.Close()
		lines := s.Tail("a1", 2000, "", time.Time{})
		if len(lines) != 2000 || lines[0].Text != "line 500" || lines[1999].Text != "line 2499" {
			t.Fatalf("got %d lines, first %+v", len(lines), lines[0])
		}
		if l := lines[0]; l.Stream != "stdout" || l.Instance != "i1" || !l.Time.Equal(now) {
			t.Errorf("line %+v", l)
		}
		if got := s.Tail("a1", 10, "stderr", time.Time{}); len(got) != 0 {
			t.Errorf("stderr filter: %d lines", len(got))
		}
	})

	t.Run("long line cut, status line consumed", func(t *testing.T) {
		s, dir := newStore(t)
		w := s.Writer("a1", "i1", "stderr")
		write(t, w, "npme-sandbox: landlock=7 fs=on net=on scope=on seccomp=on\n")
		write(t, w, strings.Repeat("x", 20<<10)+"\nnext\npartial")
		w.Close()
		lines := s.Tail("a1", 10, "", time.Time{})
		if len(lines) != 3 || len(lines[0].Text) != 16<<10 || lines[1].Text != "next" || lines[2].Text != "partial" {
			t.Fatalf("got %d lines: %.40q", len(lines), lines)
		}
		data, err := os.ReadFile(filepath.Join(dir, "app.log"))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), "landlock=") || !strings.HasPrefix(string(data), "2026-12-17T10:00:00.000Z stderr i1 xxx") {
			t.Errorf("app.log starts %.80q", data)
		}
	})

	t.Run("rotation keeps 3 files", func(t *testing.T) {
		s, dir := newStore(t)
		s.rateLimit = 0
		s.rotateBytes = 1000
		w := s.Writer("a1", "i1", "stdout")
		for i := range 200 {
			write(t, w, fmt.Sprintf("line %d\n", i))
		}
		w.Close()
		for _, name := range []string{"app.log", "app.log.1", "app.log.2"} {
			fi, err := os.Stat(filepath.Join(dir, name))
			if err != nil || fi.Size() > 1000 {
				t.Errorf("%s: %v, size %v", name, err, fi)
			}
		}
		if _, err := os.Stat(filepath.Join(dir, "app.log.3")); err == nil {
			t.Error("app.log.3 exists")
		}
	})

	t.Run("rate limit", func(t *testing.T) {
		s, dir := newStore(t)
		w := s.Writer("a1", "i1", "stdout")
		for i := range 3000 {
			write(t, w, fmt.Sprintf("line %d\n", i))
		}
		w.Close()
		data, err := os.ReadFile(filepath.Join(dir, "app.log"))
		if err != nil {
			t.Fatal(err)
		}
		var stored, notes int
		for line := range strings.Lines(string(data)) {
			if strings.Contains(line, "dropped 1000 lines") {
				notes++
			} else {
				stored++
			}
		}
		if stored != 2000 || notes != 1 {
			t.Errorf("stored %d lines and %d notes, want 2000 and 1", stored, notes)
		}
		lines := s.Tail("a1", 2000, "", time.Time{})
		if last := lines[len(lines)-1]; !strings.Contains(last.Text, "dropped 1000 lines") {
			t.Errorf("last line %+v", last)
		}
	})

	t.Run("live stream limits, close, tail after restart", func(t *testing.T) {
		s, dir := newStore(t)
		var cancels []func()
		for i := range 8 {
			_, cancel, err := s.Subscribe("a1", fmt.Sprintf("user%d", i/3))
			if err != nil {
				t.Fatalf("stream %d: %v", i, err)
			}
			cancels = append(cancels, cancel)
		}
		if _, _, err := s.Subscribe("a1", "other"); err != ErrTooManyStreams {
			t.Fatalf("9th stream: %v", err)
		}
		cancels[0]()
		if _, _, err := s.Subscribe("a1", "user0"); err != nil {
			t.Fatalf("after cancel: %v", err)
		}
		if _, _, err := s.Subscribe("a1", "user0"); err != ErrTooManyStreams {
			t.Fatalf("4th stream of user0: %v", err)
		}
		ch, _, err := s.Subscribe("a2", "other")
		if err == nil {
			t.Fatal("limit of 8 not counted across apps")
		}
		cancels[1]()
		if ch, _, err = s.Subscribe("a2", "other"); err != nil {
			t.Fatal(err)
		}
		s.Close()
		if _, ok := <-ch; ok {
			t.Error("Close left a stream open")
		}
		if _, _, err := s.Subscribe("a1", "late"); err != ErrLogsClosed {
			t.Errorf("after Close: %v", err)
		}

		w := s.Writer("a1", "i1", "stdout")
		write(t, w, "before restart\n")
		w.Close()
		s2 := NewLogStore(func(string) string { return dir }, func() time.Time { return now })
		s2.LoadTail("a1")
		if got := s2.Tail("a1", 10, "", time.Time{}); len(got) != 1 || got[0].Text != "before restart" || got[0].Instance != "i1" || !got[0].Time.Equal(now) {
			t.Errorf("tail after restart: %+v", got)
		}
	})
}
