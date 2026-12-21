package nginx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"time"
	"unicode/utf8"
)

const (
	maxTestOutput = 8 << 10
	testTimeout   = 30 * time.Second
)

// Tester checks an nginx configuration.
type Tester interface {
	Test(ctx context.Context, confPath string) error
}

// TestError is returned when nginx rejects a configuration.
type TestError struct{ Output string }

func (e *TestError) Error() string { return "nginx config test failed: " + e.Output }

// ExecTester runs "nginx -t".
type ExecTester struct{ Bin, RunDir string }

// cappedBuffer keeps at most max bytes and drops the rest. The cut is on a rune boundary.
type cappedBuffer struct {
	buf  bytes.Buffer
	max  int
	full bool
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	if room := c.max - c.buf.Len(); !c.full && room > 0 {
		if room >= len(p) {
			c.buf.Write(p)
			return len(p), nil
		}
		cut := room
		for cut > 0 && !utf8.RuneStart(p[cut]) {
			cut--
		}
		c.buf.Write(p[:cut])
		c.full = true
	}
	return len(p), nil
}

func (t *ExecTester) Test(ctx context.Context, confPath string) error {
	if err := ensureRuntimeDir(t.RunDir); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, testTimeout)
	defer cancel()
	out := &cappedBuffer{max: maxTestOutput}
	cmd := exec.CommandContext(ctx, t.Bin, "-e", "stderr", "-p", t.RunDir+"/", "-c", confPath, "-t")
	cmd.Env = minimalEnv()
	cmd.SysProcAttr = procAttr(false) // the test reads the files as the user nginx runs as
	cmd.Stdout, cmd.Stderr = out, out
	cmd.WaitDelay = 2 * time.Second
	err := cmd.Run()
	if err == nil {
		return nil
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) && ctx.Err() == nil {
		return &TestError{Output: out.buf.String()}
	}
	if ctx.Err() != nil {
		return fmt.Errorf("nginx -t: %w", ctx.Err())
	}
	return fmt.Errorf("nginx -t: %w", err)
}

// minimalEnv is the environment of nginx processes: npme's own environment may hold the master key or DB DSN.
func minimalEnv() []string {
	env := []string{"PATH=" + os.Getenv("PATH")}
	if tz, ok := os.LookupEnv("TZ"); ok {
		env = append(env, "TZ="+tz)
	}
	return env
}

// HasHTTP3 reports whether the nginx binary was built with the HTTP/3 module ("nginx -V" lists
// --with-http_v3_module).
func HasHTTP3(ctx context.Context, bin string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, testTimeout)
	defer cancel()
	out := &cappedBuffer{max: 64 << 10}
	cmd := exec.CommandContext(ctx, bin, "-V")
	cmd.Env = minimalEnv()
	cmd.Stdout, cmd.Stderr = out, out
	cmd.WaitDelay = 2 * time.Second
	if err := cmd.Run(); err != nil {
		return false, fmt.Errorf("nginx -V: %w", err)
	}
	return bytes.Contains(out.buf.Bytes(), []byte("--with-http_v3_module")), nil
}

// HasStubStatus reports whether the nginx binary was built with the stub_status module ("nginx -V" lists
// --with-http_stub_status_module).
func HasStubStatus(ctx context.Context, bin string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, testTimeout)
	defer cancel()
	out := &cappedBuffer{max: 64 << 10}
	cmd := exec.CommandContext(ctx, bin, "-V")
	cmd.Env = minimalEnv()
	cmd.Stdout, cmd.Stderr = out, out
	cmd.WaitDelay = 2 * time.Second
	if err := cmd.Run(); err != nil {
		return false, fmt.Errorf("nginx -V: %w", err)
	}
	return bytes.Contains(out.buf.Bytes(), []byte("--with-http_stub_status_module")), nil
}
