package builds

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func TestScrub(t *testing.T) {
	sc := NewScrubber("fake-token-123", "s3cr3t-value", "abc")
	cases := []struct{ in, want string }{
		{"auth fake-token-123 and s3cr3t-value", "auth *** and ***"},
		{"abc stays", "abc stays"},
		{"clone https://user:pw@registry.example.test/x", "clone https://***@registry.example.test/x"},
		{"token npme_01abc_XYZ-123", "token ***"},
		{"gh " + "ghp_" + strings.Repeat("a", 36), "gh ***"},
		{"gl " + "glpat-" + strings.Repeat("b", 20), "gl ***"},
		{"-----BEGIN OPENSSH PRIVATE KEY-----", "***"},
	}
	for _, c := range cases {
		if got := sc.Scrub(c.in); got != c.want {
			t.Errorf("Scrub(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	if got := (*Scrubber)(nil).Scrub("npme_a_b"); got != "***" {
		t.Errorf("nil scrubber: %q", got)
	}
}

func TestBuildLog(t *testing.T) {
	dir := t.TempDir()
	clock := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	ls := NewLogStore(dir, func() time.Time { clock = clock.Add(time.Millisecond); return clock })
	sc := NewScrubber("fake-token-123")

	// Order, stage, stream, scrubbing and the 16 KiB cut.
	b := ls.Open("b1", sc)
	b.Note(StageFetch, "clone %s", "https://example.test/repo")
	w := b.Writer(StageInstall, "out")
	fmt.Fprint(w, "one\ntwo fake-token-123\npart")
	fmt.Fprint(w, "ial\n"+strings.Repeat("x", 20<<10)+"\nafter\n")
	w.Close()
	size := b.Close(StatusSucceeded)
	data, _ := os.ReadFile(ls.path("b1"))
	if int64(len(data)) != size {
		t.Fatalf("size %d, file %d", size, len(data))
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 6 {
		t.Fatalf("lines = %d", len(lines))
	}
	for i, want := range []struct{ stage, stream, text string }{
		{"fetch", "npme", "clone https://example.test/repo"}, {"install", "out", "one"}, {"install", "out", "two ***"},
		{"install", "out", "partial"}, {"install", "out", strings.Repeat("x", maxLogLine)}, {"install", "out", "after"},
	} {
		p := parseLine(lines[i])
		if string(p.Stage) != want.stage || p.Stream != want.stream || p.Text != want.text {
			t.Errorf("line %d = %+v", i, p)
		}
	}
	if strings.Contains(string(data), "fake-token-123") {
		t.Error("secret in file")
	}
	text, trunc, err := ls.Tail("b1", 2)
	if err != nil || !trunc || strings.Count(text, "\n") != 1 || !strings.HasSuffix(text, " after") {
		t.Errorf("Tail = %q %v %v", text, trunc, err)
	}

	// A secret across the 16 KiB cut is scrubbed before the cut, not left as its first part (T7).
	bs := ls.Open("b1s", sc)
	ws := bs.Writer(StageBuild, "out")
	fmt.Fprint(ws, strings.Repeat("y", maxLogLine-5)+"fake-token-123 and more\n")
	ws.Close()
	bs.Close(StatusSucceeded)
	if data, _ := os.ReadFile(ls.path("b1s")); strings.Contains(string(data), "fake-") {
		t.Error("the first part of a secret across the cut is in the file")
	}

	// File cap.
	ls.maxFile = 1 << 10
	c := ls.Open("b2", nil)
	for i := 0; i < 50; i++ {
		c.Note(StageBuild, "line %d with some padding text to fill the file", i)
	}
	c.Close(StatusFailed)
	data, _ = os.ReadFile(ls.path("b2"))
	if n := strings.Count(string(data), "log truncated at 1 KiB"); n != 1 {
		t.Errorf("truncation lines = %d", n)
	}
	if !strings.Contains(string(data), "more lines not stored") || len(data) > 1<<10+200 {
		t.Errorf("file = %d bytes", len(data))
	}
	ls.maxFile = maxLogFile

	// Backlog after 1500 lines, then live lines and Done; a slow subscriber counts drops.
	d := ls.Open("b3", nil)
	for i := 0; i < 1500; i++ {
		d.Note(StageBuild, "n%d", i)
	}
	backlog, ch, cancel, err := ls.Subscribe("b3", "u1")
	if err != nil || len(backlog) != 1000 || backlog[0].Text != "n500" || backlog[999].Text != "n1499" {
		t.Fatalf("backlog %d %v", len(backlog), err)
	}
	_, slow, cancelSlow, _ := ls.Subscribe("b3", "u2")
	d.Note(StageBuild, "live")
	if ev := <-ch; ev.Line == nil || ev.Line.Text != "live" {
		t.Errorf("first live event = %+v", ev)
	}
	for i := 0; i < 400; i++ {
		d.Note(StageBuild, "burst")
	}
	d.Close(StatusSucceeded)
	var done Status
	dropped := 0
	for ev := range slow {
		dropped += ev.Dropped
		if ev.Done != "" {
			done = ev.Done
		}
	}
	if dropped == 0 || done != StatusSucceeded {
		t.Errorf("slow: dropped %d done %q", dropped, done)
	}
	cancel()
	cancelSlow()

	// Finished build: file backlog, closed channel.
	backlog, ch, _, err = ls.Subscribe("b3", "u1")
	if _, open := <-ch; err != nil || open || len(backlog) != 1000 {
		t.Errorf("finished: %d %v", len(backlog), err)
	}

	// Stream limits.
	e := ls.Open("b4", nil)
	var cancels []func()
	for i := 0; i < 3; i++ {
		_, _, cf, err := ls.Subscribe("b4", "k")
		if err != nil {
			t.Fatal(err)
		}
		cancels = append(cancels, cf)
	}
	if _, _, _, err := ls.Subscribe("b4", "k"); err != ErrTooManyStreams {
		t.Errorf("per key: %v", err)
	}
	cancels[0]()
	if _, _, cf, err := ls.Subscribe("b4", "k"); err != nil {
		t.Errorf("after cancel: %v", err)
	} else {
		cf()
	}
	e.Close(StatusCancelled)

	ls.Remove("b1")
	if _, err := os.Stat(ls.path("b1")); !os.IsNotExist(err) {
		t.Error("Remove left the file")
	}
}

// TestLogStoreClose: Close ends live log streams of running builds, so http.Server.Shutdown does not wait for them
// until its timeout (B-I3); later streams get the backlog without live events.
func TestLogStoreClose(t *testing.T) {
	ls := NewLogStore(t.TempDir(), time.Now)
	b := ls.Open("b1", nil)
	b.Note(StageBuild, "first")
	_, ch, cancel, err := ls.Subscribe("b1", "u1")
	if err != nil {
		t.Fatal(err)
	}
	defer cancel()
	ls.Close()
	select {
	case _, open := <-ch:
		if open {
			t.Fatal("event after Close")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the live stream did not end at Close")
	}
	backlog, ch2, cancel2, err := ls.Subscribe("b1", "u1")
	defer cancel2()
	if _, open := <-ch2; err != nil || open || len(backlog) != 1 {
		t.Fatalf("after Close: %d %v", len(backlog), err)
	}
	b.Note(StageBuild, "still logged")
	b.Close(StatusSucceeded)
}
