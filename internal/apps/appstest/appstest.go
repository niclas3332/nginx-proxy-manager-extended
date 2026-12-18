// Package appstest runs apps inside the test process, for tests outside a real kernel (macOS, non-root CI): an
// instance is an HTTP server on the app's port, extract/clean/du/pack run through sandbox.RunGoMode without
// restrictions and builds run as plain "/bin/sh -c" children. The real launcher is covered by the real-kernel tests.
package appstest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/apps"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sandbox"
)

// Chown is a no-op apps.Layout.Chown: outside apps mode the test may not give folders to app uids.
func Chown(string, int, int) error { return nil }

// Exec is an apps.Executor that runs everything in process.
type Exec struct {
	// Handler returns what an instance of version v serves; nil (or a nil result) answers 200 "ok".
	Handler func(a apps.App, v apps.Version) http.Handler

	mu     sync.Mutex
	events []string
}

var _ apps.Executor = (*Exec)(nil)

// Events lists "start <app name> <port>" and "stop <app name> <port>" in the order they happened.
func (e *Exec) Events() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string(nil), e.events...)
}

func (e *Exec) record(kind string, a apps.App, port int) {
	e.mu.Lock()
	e.events = append(e.events, kind+" "+a.Name+" "+strconv.Itoa(port))
	e.mu.Unlock()
}

// Start serves the handler of version v on 127.0.0.1:port. Stop shuts the server down and reports SIGTERM; a server
// that fails on its own reports exit code 1.
func (e *Exec) Start(_ context.Context, a apps.App, v apps.Version, _ string, port int, _ []string, _ apps.InstanceDirs) (*apps.Instance, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		return nil, err
	}
	var h http.Handler
	if e.Handler != nil {
		h = e.Handler(a, v)
	}
	if h == nil {
		h = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") })
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second}
	done := make(chan apps.Exit, 1)
	var once sync.Once
	exit := func(x apps.Exit) apps.Exit {
		once.Do(func() { done <- x })
		return x
	}
	go func() {
		if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
			exit(apps.Exit{Code: 1, At: time.Now()})
		}
	}()
	e.record("start", a, port)
	stop := func(timeout time.Duration) apps.Exit {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			srv.Close()
		}
		e.record("stop", a, port)
		return exit(apps.Exit{Code: -1, Signal: "SIGTERM", At: time.Now()})
	}
	return apps.NewInstance(fmt.Sprintf("test%d", port), port, os.Getpid(), stop, done), nil
}

// RunMode runs extract, clean, du and pack through sandbox.RunGoMode (a failure is an *apps.LaunchError with the
// launcher's exit code, sandbox.ModeExitCode; the notes of pack go to apps.PackNotes(out)) and builds as plain
// children with the spec's argv, folder and env.
func (e *Exec) RunMode(ctx context.Context, _ apps.App, s sandbox.Spec, stdin *os.File, out io.Writer) (apps.Exit, error) {
	switch s.Mode {
	case sandbox.ModeExtract, sandbox.ModeClean, sandbox.ModeDU, sandbox.ModePack:
		if err := sandbox.RunGoMode(ctx, s, stdin, out, apps.PackNotes(out)); err != nil {
			code := sandbox.ModeExitCode(err)
			return apps.Exit{Code: code, At: time.Now()}, &apps.LaunchError{Code: code, Text: err.Error()}
		}
		return apps.Exit{At: time.Now()}, nil
	case sandbox.ModeBuild:
		if len(s.Argv) == 0 {
			return apps.Exit{}, errors.New("appstest: build without a command")
		}
		cmd := exec.CommandContext(ctx, s.Argv[0], s.Argv[1:]...)
		cmd.Dir, cmd.Env = s.Dir, append([]string{}, s.Env...)
		cmd.Stdout, cmd.Stderr = out, out
		err := cmd.Run()
		if cmd.ProcessState == nil {
			return apps.Exit{}, err
		}
		if ctx.Err() != nil {
			return apps.Exit{Code: cmd.ProcessState.ExitCode(), At: time.Now()}, ctx.Err()
		}
		return apps.Exit{Code: cmd.ProcessState.ExitCode(), At: time.Now()}, nil
	default:
		return apps.Exit{}, fmt.Errorf("appstest: RunMode does not run mode %q", s.Mode)
	}
}

// RunUID is RunMode for a site build uid (in process: the uid is not used).
func (e *Exec) RunUID(ctx context.Context, _ int, s sandbox.Spec, stdin *os.File, out io.Writer) (apps.Exit, error) {
	return e.RunMode(ctx, apps.App{}, s, stdin, out)
}

// RunIn is Runner.RunIn in process (the uid is not used).
func (e *Exec) RunIn(ctx context.Context, _ int, _ string, s sandbox.Spec, out io.Writer) (apps.Exit, error) {
	return e.RunMode(ctx, apps.App{}, s, nil, out)
}
