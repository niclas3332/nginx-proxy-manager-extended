package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// appPollInterval is how often "npme deploy --app" asks for the state of the build.
var appPollInterval = 2 * time.Second

type appDeployArgs struct {
	app, baseURL, deployURL, label, path string
	instance                             string // fleet instance of a --deploy-url upload (with --url baseURL points at it)
	activate, dryRun, wait               bool
	timeout                              time.Duration
}

type appDeployState struct {
	VersionID  string    `json:"version_id"`
	Stage      string    `json:"stage"`
	Error      string    `json:"error"`
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at"`
	// Stopped: the deploy is done, but the app was stopped while the new version started.
	Stopped bool `json:"stopped"`
}

type appDeployVersion struct {
	ID     string `json:"id"`
	Number int    `json:"number"`
	Label  string `json:"label"`
	Status string `json:"status"`
	Stage  string `json:"stage"`
	Error  string `json:"error"`
	// ActivatedAt is the last activation; set once the version went live.
	ActivatedAt time.Time `json:"activated_at"`
	// Deploy is the last deploy of the version (list-app-versions), also one that a newer deploy replaced.
	Deploy *appDeployState `json:"deploy"`
}

// deployApp uploads a folder or archive as a new version of an app and, unless told not to, waits for the build.
func deployApp(ctx context.Context, c *deployClient, a appDeployArgs) error {
	q := url.Values{}
	q.Set("activate", strconv.FormatBool(a.activate))
	if a.dryRun {
		q.Set("dry_run", "true")
	}
	if a.label != "" {
		q.Set("label", a.label)
	}
	viaDeployURL := a.deployURL != ""
	target := a.baseURL + "/api/v1/apps/" + url.PathEscape(a.app) + "/versions?" + q.Encode()
	if viaDeployURL {
		q.Set("app", a.app)
		if a.wait {
			q.Set("wait", "true")
		}
		if a.instance != "" {
			q.Set("instance", a.instance)
		}
		target = a.deployURL + "?" + q.Encode()
	} else if a.instance != "" {
		q.Set("source", "push") // like --deploy-url: the version shows it was pushed
		target = a.baseURL + "/api/v1/apps/" + url.PathEscape(a.app) + "/versions?" + q.Encode()
	}
	body, err := openArchive(a.path, nil)
	if err != nil {
		return err
	}
	defer body.Close()

	resp, err := c.do(ctx, http.MethodPost, target, body)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var res struct {
		Version appDeployVersion `json:"version"`
		Deploy  *appDeployState  `json:"deploy"`
		DryRun  bool             `json:"dry_run"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&res); err != nil {
		return fmt.Errorf("read the answer: %w", err)
	}
	v := res.Version
	if res.DryRun {
		fmt.Fprintf(c.out, "Dry run: the archive for app %s is valid, nothing stored.\n", clean(a.app, 100))
		return nil
	}
	if viaDeployURL {
		if !a.wait {
			fmt.Fprintf(c.out, "Uploaded version %d of app %s; the build continues on the server.\n", v.Number, clean(a.app, 100))
			return nil
		}
		return c.finishApp(ctx, a, v, res.Deploy, 0, false)
	}
	if !a.wait {
		fmt.Fprintf(c.out, "Uploaded version %d of app %s; the build continues on the server.\n", v.Number, clean(a.app, 100))
		return nil
	}
	return c.pollApp(ctx, a, v)
}

// pollApp asks the app every appPollInterval until the deploy of version v ended or a.timeout passed.
func (c *deployClient) pollApp(ctx context.Context, a appDeployArgs, v appDeployVersion) error {
	appPath := a.baseURL + "/api/v1/apps/" + url.PathEscape(a.app)
	ctx, cancel := context.WithTimeout(ctx, a.timeout)
	defer cancel()
	for {
		var got struct { // get-app answers {"app": {...}}
			App struct {
				Port   int             `json:"port"`
				Deploy *appDeployState `json:"deploy"`
			} `json:"app"`
		}
		if err := c.getJSON(ctx, appPath, &got); err != nil {
			return c.pollError(ctx, a, err)
		}
		st := got.App
		var vs struct {
			Versions []appDeployVersion `json:"versions"`
		}
		if err := c.getJSON(ctx, appPath+"/versions", &vs); err != nil {
			return c.pollError(ctx, a, err)
		}
		cur, newest := v, ""
		for i, x := range vs.Versions { // newest first
			if i == 0 {
				newest = x.ID
			}
			if x.ID == v.ID {
				cur = x
			}
		}
		d := st.Deploy
		if d != nil && d.VersionID != v.ID {
			d = nil
		}
		if d == nil && cur.Deploy != nil && cur.Deploy.VersionID == v.ID {
			d = cur.Deploy // a newer deploy replaced it: its own result, not a guess from activated_at
		}
		switch {
		case d != nil && (d.Stage == "done" || d.Stage == "failed"):
			return c.finishApp(ctx, a, cur, d, st.Port, true)
		case cur.Status == "failed":
			return c.finishApp(ctx, a, cur, &appDeployState{VersionID: v.ID, Stage: "failed", Error: cur.Error}, st.Port, true)
		case cur.Status == "ready" && !a.activate:
			fmt.Fprintf(c.out, "Uploaded version %d of app %s: built, not activated.\n", cur.Number, clean(a.app, 100))
			return nil
		case d == nil && newest != v.ID && cur.Status != "building" && cur.Status != "extracting":
			if !cur.ActivatedAt.IsZero() { // it went live; a newer deploy started between two polls
				return c.finishApp(ctx, a, cur, &appDeployState{VersionID: v.ID, Stage: "done"}, 0, true)
			}
			return fmt.Errorf("another deploy of app %s replaced version %d before it went live; see the app in the admin UI",
				clean(a.app, 100), cur.Number)
		}
		select {
		case <-ctx.Done():
			return c.pollError(ctx, a, ctx.Err())
		case <-time.After(appPollInterval):
		}
	}
}

func (c *deployClient) pollError(ctx context.Context, a appDeployArgs, err error) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return fmt.Errorf("the deploy of app %s did not finish within %s; it continues on the server", clean(a.app, 100), a.timeout)
	}
	return err
}

func (c *deployClient) getJSON(ctx context.Context, target string, v any) error {
	pc := *c
	if c.poll != nil {
		pc.client = c.poll
	}
	resp, err := pc.do(ctx, http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(v); err != nil {
		return fmt.Errorf("read the answer: %w", err)
	}
	return nil
}

// finishApp prints the result of an ended deploy, or returns an error (with the build log tail when it can be read).
func (c *deployClient) finishApp(ctx context.Context, a appDeployArgs, v appDeployVersion, d *appDeployState, port int, canLog bool) error {
	name := clean(a.app, 100)
	switch {
	case d == nil || (d.Stage != "done" && d.Stage != "failed"):
		return fmt.Errorf("the deploy of version %d of app %s is still running on the server; follow it with --url or in the admin UI", v.Number, name)
	case d.Stage == "failed":
		msg := fmt.Sprintf("the deploy of version %d of app %s failed", v.Number, name)
		if v.Stage != "" {
			msg += " in stage " + clean(v.Stage, 30)
		}
		if e := clean(strings.TrimSpace(d.Error), 500); e != "" {
			msg += ": " + e
		}
		if canLog && v.ID != "" {
			logCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
			defer cancel()
			var bl struct {
				Log string `json:"log"`
			}
			err := c.getJSON(logCtx, a.baseURL+"/api/v1/apps/"+url.PathEscape(a.app)+"/versions/"+url.PathEscape(v.ID)+"/build-log?tail=40", &bl)
			if err == nil && strings.TrimSpace(bl.Log) != "" {
				var lines []string
				for _, l := range strings.Split(strings.TrimRight(bl.Log, "\n"), "\n") {
					lines = append(lines, "  "+clean(l, 500))
				}
				msg += "\nbuild log (last lines):\n" + strings.Join(lines, "\n")
			}
		}
		return errors.New(msg)
	}
	label := ""
	if v.Label != "" {
		label = fmt.Sprintf(" (%q)", clean(v.Label, 200))
	}
	built := ""
	if !d.StartedAt.IsZero() && d.FinishedAt.After(d.StartedAt) {
		built = fmt.Sprintf("built in %ds", int(d.FinishedAt.Sub(d.StartedAt).Round(time.Second).Seconds()))
	}
	live := "live"
	switch {
	case !a.activate:
		live = "built, not activated"
	case d.Stopped:
		live = "active, but stopped (the app was stopped while it started; start the app to run it)"
	case port > 0:
		live = fmt.Sprintf("live on port %d", port)
	}
	if built != "" {
		live = built + ", " + live
	}
	fmt.Fprintf(c.out, "Deployed version %d%s of app %s: %s.\n", v.Number, label, name, live)
	return nil
}
