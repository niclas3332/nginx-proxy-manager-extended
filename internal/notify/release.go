package notify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"golang.org/x/mod/semver"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
)

const (
	updateKey          = "notify.update"
	releaseFirstRun    = 5 * time.Minute
	releaseInterval    = 24 * time.Hour
	releaseMaxBody     = 1 << 20
	releaseHTTPTimeout = 15 * time.Second
)

// UpdateStatus is the result of the last update check plus the current switches.
type UpdateStatus struct {
	Enabled   bool      `json:"enabled"`
	ForcedOff bool      `json:"forced_off"` // NPME_UPDATE_CHECK=off
	Current   string    `json:"current"`
	Latest    string    `json:"latest"`
	URL       string    `json:"url"`
	Available bool      `json:"available"`
	CheckedAt time.Time `json:"checked_at"`
	Error     string    `json:"error"`
}

// ReleaseChecker asks GitHub once a day for the latest release (Ruling 20). Only a User-Agent is sent.
type ReleaseChecker struct {
	BaseURL   string // "https://api.github.com"
	Repo      string // "niclas3332/nginx-proxy-manager-extended"
	Current   string // version.Version
	ForcedOff bool
	Client    *http.Client // nil: 15 s timeout, redirects only to the same host
}

func (c *ReleaseChecker) client() *http.Client {
	if c.Client != nil {
		return c.Client
	}
	return &http.Client{
		Timeout: releaseHTTPTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 || req.URL.Host != via[0].URL.Host {
				return errors.New("redirect to another host not followed")
			}
			return nil
		},
	}
}

// semverOf returns v as a semver string ("0.1.0" and "v0.1.0" both work); "" for dev/main builds and other text.
func semverOf(v string) string {
	if v != "" && v[0] >= '0' && v[0] <= '9' {
		v = "v" + v
	}
	if !semver.IsValid(v) {
		return ""
	}
	return v
}

// newer reports whether latest is a higher version than current; a current that is no version never compares.
func newer(latest, current string) bool {
	cur, lat := semverOf(current), semverOf(latest)
	return cur != "" && lat != "" && semver.Compare(lat, cur) > 0
}

func (s *Service) loadUpdate(ctx context.Context) (UpdateStatus, error) {
	v, ok, err := s.st.KVGet(ctx, updateKey)
	if err != nil || !ok {
		return UpdateStatus{}, err
	}
	var u UpdateStatus
	if json.Unmarshal([]byte(v), &u) != nil {
		return UpdateStatus{}, nil // unreadable: the next check replaces it
	}
	return u, nil
}

func (s *Service) currentVersion() string {
	if s.release != nil && s.release.Current != "" {
		return s.release.Current
	}
	return s.version
}

// UpdateStatus returns the stored result of the last check with the current settings.
func (s *Service) UpdateStatus(ctx context.Context) (UpdateStatus, error) {
	u, err := s.loadUpdate(ctx)
	if err != nil {
		return UpdateStatus{}, err
	}
	st, err := s.repo.LoadSettings(ctx)
	if err != nil {
		return UpdateStatus{}, err
	}
	u.ForcedOff = s.release != nil && s.release.ForcedOff
	u.Enabled = s.release != nil && !u.ForcedOff && st.UpdateCheck
	u.Current = s.currentVersion()
	u.Available = u.Latest != "" && newer(u.Latest, u.Current)
	return u, nil
}

// Check asks GitHub for the latest release, stores the result in kv notify.update and publishes
// npme.release_available once per new tag. It does nothing (no request) when the check is off. A failure is
// stored in Error (the previous Latest stays), logged at warn and returned.
func (c *ReleaseChecker) Check(ctx context.Context, s *Service) (UpdateStatus, error) {
	st, err := s.repo.LoadSettings(ctx)
	if err != nil {
		return UpdateStatus{}, err
	}
	if c.ForcedOff || !st.UpdateCheck {
		return s.UpdateStatus(ctx)
	}
	prev, err := s.loadUpdate(ctx)
	if err != nil {
		return UpdateStatus{}, err
	}
	tag, url, fetchErr := c.fetch(ctx)
	u := prev
	u.CheckedAt = s.stamp()
	if fetchErr != nil {
		u.Error = fetchErr.Error()
		s.log.Warn("update check failed", "error", u.Error)
	} else {
		u.Error, u.Latest, u.URL = "", tag, url
	}
	if err := s.saveUpdate(ctx, u); err != nil {
		return UpdateStatus{}, err
	}
	out, err := s.UpdateStatus(ctx)
	if err != nil {
		return UpdateStatus{}, err
	}
	if fetchErr != nil {
		return out, fetchErr
	}
	if out.Available && tag != prev.Latest {
		s.Publish(events.Event{
			Type:  events.ReleaseAvailable,
			Key:   tag,
			Title: "npme " + tag + " is available",
			Message: "You run " + out.Current + ". Update the image (Compose: docker compose pull && docker compose up -d; " +
				"Unraid: Check for updates).",
			Fields: map[string]string{"current_version": out.Current, "latest_version": tag, "release_url": url},
			Path:   "/settings",
		})
	}
	return out, nil
}

func (s *Service) saveUpdate(ctx context.Context, u UpdateStatus) error {
	// the switches are not stored: UpdateStatus derives them
	u.Enabled, u.ForcedOff, u.Available, u.Current = false, false, false, ""
	b, err := json.Marshal(u)
	if err != nil {
		return err
	}
	return s.st.KVSet(ctx, updateKey, string(b))
}

// fetch returns the latest tag and its release page. Errors carry no URL.
func (c *ReleaseChecker) fetch(ctx context.Context) (tag, url string, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(c.BaseURL, "/")+"/repos/"+c.Repo+"/releases/latest", nil)
	if err != nil {
		return "", "", errors.New("invalid update check address")
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "npme/"+c.Current)
	resp, err := c.client().Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return "", "", errors.New("update check cancelled")
		}
		return "", "", errors.New("GitHub is not reachable")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("GitHub answered HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, releaseMaxBody+1))
	if err != nil {
		return "", "", errors.New("reading the GitHub answer failed")
	}
	if len(body) > releaseMaxBody {
		return "", "", errors.New("the GitHub answer is larger than 1 MiB")
	}
	var r struct {
		TagName string `json:"tag_name"`
	}
	if json.Unmarshal(body, &r) != nil {
		return "", "", errors.New("the GitHub answer is not valid JSON")
	}
	if semverOf(r.TagName) == "" || !strings.HasPrefix(r.TagName, "v") {
		return "", "", errors.New("the GitHub answer has no valid version tag")
	}
	// built from the validated tag, not taken from the answer
	return r.TagName, "https://github.com/" + c.Repo + "/releases/tag/" + r.TagName, nil
}

// releaseLoop checks 5 minutes after the start and then every 24 hours until ctx ends.
func (s *Service) releaseLoop(ctx context.Context) {
	if s.release == nil {
		return
	}
	wait := releaseFirstRun
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		if _, err := s.release.Check(ctx, s); err != nil && ctx.Err() == nil {
			s.log.Debug("update check ended with an error", "error", err)
		}
		wait = releaseInterval
	}
}
