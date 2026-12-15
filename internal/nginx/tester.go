package nginx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"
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

// cappedBuffer keeps at most max bytes and drops the rest.
type cappedBuffer struct {
	buf bytes.Buffer
	max int
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	if room := c.max - c.buf.Len(); room > 0 {
		c.buf.Write(p[:min(room, len(p))])
	}
	return len(p), nil
}

// ensureRuntimeDir creates <runDir>/nginx (temp and cache paths) with mode 0700.
func ensureRuntimeDir(runDir string) error {
	return os.MkdirAll(filepath.Join(runDir, "nginx"), 0o700)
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
