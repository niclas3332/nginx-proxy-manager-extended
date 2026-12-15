package nginx

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

// Controller renders a host state into a tested generation and activates it.
// Supervisor may be nil (tests); then Activate only switches the generation.
type Controller struct {
	Manager    *Manager
	Supervisor *Supervisor
	Options    Options
}

// Pending is a rendered and tested generation that is not yet active.
type Pending struct {
	c   *Controller
	gen *Generation
}

// Prepare renders st, writes it to a new generation and runs the config test.
func (c *Controller) Prepare(ctx context.Context, st hosts.State) (*Pending, error) {
	g, err := c.Manager.Prepare(ctx, func(genDir string) (Files, error) {
		o := c.Options
		o.GenDir = genDir
		return Render(st, o)
	})
	if err != nil {
		return nil, err
	}
	return &Pending{c: c, gen: g}, nil
}

// Diff is the unified diff against the active generation.
func (p *Pending) Diff() string { return p.gen.Diff }

// Activate switches to the generation and reloads nginx when nginx is running.
// A stopped nginx is not reloaded: it starts with the new config.
func (p *Pending) Activate() error {
	if err := p.c.Manager.Activate(p.gen); err != nil {
		return err
	}
	if p.c.Supervisor != nil {
		// not running: the restart reads "current", so there is nothing to reload
		if err := p.c.Supervisor.Reload(); err != nil && !errors.Is(err, ErrNotRunning) {
			return fmt.Errorf("activated generation, reload failed: %w", err)
		}
	}
	return nil
}

// Discard removes the generation without activating it.
func (p *Pending) Discard() { p.c.Manager.Discard(p.gen) }

// RedactedDiff renders both states in memory with every snippet hidden and returns their unified diff.
// Nothing is written and nginx is not involved.
func (c *Controller) RedactedDiff(before, after hosts.State) (string, error) {
	o := c.Options
	o.GenDir = filepath.Join(c.Manager.dir, "gens", "redacted")
	o.RedactSnippets = true
	a, err := Render(before, o)
	if err != nil {
		return "", err
	}
	b, err := Render(after, o)
	if err != nil {
		return "", err
	}
	return diffFiles(a, o.GenDir, b, o.GenDir), nil
}
