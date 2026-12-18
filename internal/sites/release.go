package sites

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

const (
	pollInterval       = 30 * time.Second
	manualCheckLimit   = 10 // "Check now" per minute and instance
	manualCheckWindow  = time.Minute
	defaultAssetName   = "site.zip"
	maxReleaseFailures = 3 // failed tries of one deploy key before the poller skips it
)

// Release check results (Ruling 20, also the metric label).
const (
	ResultNotModified = "not_modified"
	ResultUnchanged   = "unchanged"
	ResultDeployed    = "deployed"
	ResultFailed      = "failed"
	ResultRateLimited = "rate_limited"
	ResultSkipped     = "skipped"
)

// ErrNoReleaseSource means the site has no GitHub release source.
var ErrNoReleaseSource = errors.New("the site has no release source")

// ReleaseInput sets a site's release source. Zero values: AssetName site.zip, IntervalMinutes 5 with a token and
// 10 without. Token nil keeps the stored token, "" removes it.
type ReleaseInput struct {
	Enabled         bool
	Repo, AssetName string
	IntervalMinutes int
	AutoActivate    bool
	Token           *string
}

// CheckResult is the outcome of one release check. Version is set when a new version was stored.
type CheckResult struct {
	Result  string
	Tag     string
	Version *Version
	Error   string
}

var pollerActor = Actor{Principal: authz.Principal{Kind: authz.PrincipalSystem, Label: "GitHub release poller"}, IP: "local"}

func releaseAAD(siteID string) string { return "site_release:" + siteID }

var repoRe = regexp.MustCompile(`^[A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100}$`)

func validateRelease(rs ReleaseSource) error {
	if !repoRe.MatchString(rs.Repo) {
		return &hosts.ValidationError{Field: "repo", Reason: "must be owner/name of a GitHub repository"}
	}
	if name := rs.Repo[strings.IndexByte(rs.Repo, '/')+1:]; name == "." || name == ".." {
		return &hosts.ValidationError{Field: "repo", Reason: "must be owner/name of a GitHub repository"}
	}
	a := rs.AssetName
	okSuffix := strings.HasSuffix(a, ".zip") || strings.HasSuffix(a, ".tar.gz") || strings.HasSuffix(a, ".tgz") || strings.HasSuffix(a, ".tar")
	if !okSuffix || len(a) > 255 || !utf8.ValidString(a) || strings.ContainsRune(a, '/') || strings.ContainsFunc(a, unicode.IsControl) {
		return &hosts.ValidationError{Field: "asset_name", Reason: "must be a file name (at most 255 bytes) ending in .zip, .tar.gz, .tgz or .tar"}
	}
	if rs.TokenSealed != "" && (rs.IntervalMinutes < 2 || rs.IntervalMinutes > 1440) {
		return &hosts.ValidationError{Field: "interval_minutes", Reason: "must be between 2 and 1440 with a token"}
	}
	if rs.TokenSealed == "" && (rs.IntervalMinutes < 10 || rs.IntervalMinutes > 1440) {
		return &hosts.ValidationError{Field: "interval_minutes", Reason: "must be between 10 and 1440 without a token (GitHub allows few requests without one)"}
	}
	return nil
}

func validateToken(tok string) error {
	if len(tok) > 255 || strings.ContainsFunc(tok, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return &hosts.ValidationError{Field: "token", Reason: "must be a GitHub token (at most 255 printable characters)"}
	}
	return nil
}

func sourceDetails(rs ReleaseSource) map[string]any {
	return map[string]any{
		"enabled": rs.Enabled, "repo": rs.Repo, "asset_name": rs.AssetName, "interval_minutes": rs.IntervalMinutes,
		"auto_activate": rs.AutoActivate, "token_set": rs.TokenSealed != "",
	}
}

func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// ReleaseSource returns the release source of a site; ok is false when it has none.
func (s *Service) ReleaseSource(ctx context.Context, ref string) (ReleaseSource, bool, error) {
	site, err := s.Resolve(ctx, ref)
	if err != nil {
		return ReleaseSource{}, false, err
	}
	return s.repo.ReleaseSource(ctx, s.st.DB, site.ID)
}

// PutReleaseSource creates or replaces the release source of a site. The token is sealed (AAD
// site_release:<site id>) and never returned or audited. A changed repository, asset name or token starts over
// (no ETag, no failure count). The next check runs at the next poller tick (or when a rate limit ends).
func (s *Service) PutReleaseSource(ctx context.Context, a Actor, ref string, in ReleaseInput, dryRun bool) (ReleaseSource, error) {
	site, err := s.Resolve(ctx, ref)
	if err != nil {
		return ReleaseSource{}, err
	}
	if in.Token != nil && *in.Token != "" {
		if err := validateToken(*in.Token); err != nil {
			return ReleaseSource{}, err
		}
	}
	s.relMu.Lock()
	defer s.relMu.Unlock()
	old, had, err := s.repo.ReleaseSource(ctx, s.st.DB, site.ID)
	if err != nil {
		return ReleaseSource{}, err
	}
	rs := old
	if !had {
		rs = ReleaseSource{SiteID: site.ID}
	}
	if in.Token != nil {
		rs.TokenSealed = ""
		if *in.Token != "" {
			if s.box == nil {
				return ReleaseSource{}, errors.New("sites: no secret box to seal the token")
			}
			if rs.TokenSealed, err = s.box.Seal([]byte(*in.Token), releaseAAD(site.ID)); err != nil {
				return ReleaseSource{}, err
			}
		}
	}
	if in.AssetName == "" {
		in.AssetName = defaultAssetName
	}
	if in.IntervalMinutes == 0 {
		in.IntervalMinutes = 10
		if rs.TokenSealed != "" {
			in.IntervalMinutes = 5
		}
	}
	rs.Enabled, rs.Repo, rs.AssetName, rs.IntervalMinutes, rs.AutoActivate = in.Enabled, in.Repo, in.AssetName, in.IntervalMinutes, in.AutoActivate
	if err := validateRelease(rs); err != nil {
		return ReleaseSource{}, err
	}
	if !had || old.Repo != rs.Repo || old.AssetName != rs.AssetName || in.Token != nil {
		rs.ETag, rs.FailedKey, rs.Failures, rs.LastError = "", "", 0, ""
	}
	rs.NextCheckAt = later(s.stamp(), rs.RateLimitedUntil)
	if dryRun {
		return rs, nil
	}
	if err := s.write(ctx, false, func(tx *sql.Tx) error { return s.repo.PutReleaseSource(ctx, tx, rs) }); err != nil {
		return ReleaseSource{}, err
	}
	details := map[string]any{"after": sourceDetails(rs)}
	if had {
		details["before"] = sourceDetails(old)
	}
	s.auditLog(ctx, a, "site.release_source_updated", site.ID, details)
	out, _, err := s.repo.ReleaseSource(ctx, s.st.DB, site.ID)
	return out, err
}

// DeleteReleaseSource removes the release source of a site (ErrNoReleaseSource without one).
func (s *Service) DeleteReleaseSource(ctx context.Context, a Actor, ref string, dryRun bool) error {
	site, err := s.Resolve(ctx, ref)
	if err != nil {
		return err
	}
	s.relMu.Lock()
	defer s.relMu.Unlock()
	old, ok, err := s.repo.ReleaseSource(ctx, s.st.DB, site.ID)
	if err != nil {
		return err
	}
	if !ok {
		return ErrNoReleaseSource
	}
	if dryRun {
		return nil
	}
	if err := s.write(ctx, false, func(tx *sql.Tx) error { return s.repo.DeleteReleaseSource(ctx, tx, site.ID) }); err != nil {
		return err
	}
	s.auditLog(ctx, a, "site.release_source_deleted", site.ID, map[string]any{"before": sourceDetails(old)})
	return nil
}

// CheckRelease checks the release source now ("Check now"), also when it is disabled or skips a failing release.
// At most 10 per minute in the instance (ErrRateLimited); while a check of the site runs, ErrDeployInProgress.
// dryRun only checks that the source exists.
func (s *Service) CheckRelease(ctx context.Context, a Actor, ref string, dryRun bool) (CheckResult, error) {
	site, err := s.Resolve(ctx, ref)
	if err != nil {
		return CheckResult{}, err
	}
	if _, ok, err := s.repo.ReleaseSource(ctx, s.st.DB, site.ID); err != nil || !ok {
		if err == nil {
			err = ErrNoReleaseSource
		}
		return CheckResult{}, err
	}
	if dryRun {
		return CheckResult{}, nil
	}
	if !s.takeManualCheck() {
		return CheckResult{}, ErrRateLimited
	}
	res, err := s.checkSource(ctx, a, site.ID, true)
	if errors.Is(err, ErrDeployInProgress) {
		s.refundManualCheck() // nothing was asked: a check of the site runs already
	}
	return res, err
}

func (s *Service) takeManualCheck() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	s.checks = slices.DeleteFunc(s.checks, func(t time.Time) bool { return now.Sub(t) >= manualCheckWindow })
	if len(s.checks) >= manualCheckLimit {
		return false
	}
	s.checks = append(s.checks, now)
	return true
}

// refundManualCheck gives back the newest "Check now" slot.
func (s *Service) refundManualCheck() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n := len(s.checks); n > 0 {
		s.checks = s.checks[:n-1]
	}
}

// pollDue checks every due release source, one after another (Ruling 15).
func (s *Service) pollDue(ctx context.Context) {
	due, err := s.repo.DueReleaseSources(ctx, s.st.DB, s.now())
	if err != nil {
		if ctx.Err() == nil {
			s.log.Error("listing due release sources failed", "error", err)
		}
		return
	}
	for _, rs := range due {
		if ctx.Err() != nil {
			return
		}
		if _, err := s.checkSource(ctx, pollerActor, rs.SiteID, false); err != nil && ctx.Err() == nil &&
			!errors.Is(err, ErrDeployInProgress) && !errors.Is(err, ErrNoReleaseSource) && !errors.Is(err, ErrNotFound) {
			s.log.Error("checking a release source failed", "site", rs.SiteID, "error", err)
		}
	}
}

// checkOutcome is what one check found, before it is stored.
type checkOutcome struct {
	CheckResult
	etag      string    // new ETag to store ("" = keep the old one)
	key       string    // deploy key: "<tag>#<asset id>" ("<tag>" without the asset, "" before a release was read)
	stage     string    // failed: download, extract or activate
	until     time.Time // rate_limited: no request before
	transient bool      // failed because another deploy runs: not counted
	pending   bool      // failed because the asset is still uploading: counted, an event only once it is skipped
}

// checkSource runs one check of the site's release source and stores its outcome. manual (Check now) ignores
// the schedule, enabled and the skip of a failing release. A check of the same site that runs already gives
// ErrDeployInProgress. When ctx ends during the check nothing is stored.
func (s *Service) checkSource(ctx context.Context, a Actor, siteID string, manual bool) (CheckResult, error) {
	release, err := s.claimCheck(siteID)
	if err != nil {
		return CheckResult{}, err
	}
	defer release()
	return s.runClaimedCheck(ctx, a, siteID, manual)
}

// claimCheck marks a release check of the site as running; ErrDeployInProgress when one runs already.
func (s *Service) claimCheck(siteID string) (release func(), err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.checking[siteID] {
		return nil, ErrDeployInProgress
	}
	s.checking[siteID] = true
	return func() {
		s.mu.Lock()
		delete(s.checking, siteID)
		s.mu.Unlock()
	}, nil
}

// CheckRunning reports whether a release check of the site runs now (poller or Check now).
func (s *Service) CheckRunning(siteID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.checking[siteID]
}

// runClaimedCheck is checkSource for a caller that holds the site's check claim.
func (s *Service) runClaimedCheck(ctx context.Context, a Actor, siteID string, manual bool) (CheckResult, error) {
	rs, ok, err := s.repo.ReleaseSource(ctx, s.st.DB, siteID)
	if err != nil {
		return CheckResult{}, err
	}
	if !ok {
		return CheckResult{}, ErrNoReleaseSource
	}
	if !manual && (!rs.Enabled || rs.NextCheckAt.After(s.now())) {
		return CheckResult{}, nil // changed since it was listed
	}
	site, err := s.repo.Get(ctx, s.st.DB, siteID)
	if err != nil {
		return CheckResult{}, err
	}
	out := s.runCheck(ctx, a, site, rs, manual)
	if out.Result == "" {
		return CheckResult{}, ctx.Err()
	}
	if out.Result == ResultFailed {
		s.log.Warn("GitHub release check failed", "site", site.ID, "repo", rs.Repo, "stage", out.stage, "error", out.Error)
	}
	if s.metrics != nil {
		s.metrics.SiteReleaseCheck(out.Result)
	}
	saveErr := s.saveCheck(context.WithoutCancel(ctx), rs, out)
	if out.Result == ResultFailed && !out.transient {
		failures := 1 // of this key, with this check
		if out.key != "" && out.key == rs.FailedKey {
			failures = rs.Failures + 1
		}
		if !out.pending || failures >= maxReleaseFailures {
			s.publishFailed(context.WithoutCancel(ctx), site, out)
		}
	}
	return out.CheckResult, saveErr
}

// runCheck asks GitHub and deploys a new release. An empty Result means ctx ended.
func (s *Service) runCheck(ctx context.Context, a Actor, site Site, rs ReleaseSource, manual bool) checkOutcome {
	fail := func(stage, key, msg string) checkOutcome {
		return checkOutcome{CheckResult: CheckResult{Result: ResultFailed, Error: msg}, key: key, stage: stage}
	}
	limited := func(until time.Time) checkOutcome {
		return checkOutcome{CheckResult: CheckResult{Result: ResultRateLimited, Error: (&rateLimitError{until}).Error()}, until: until}
	}
	if s.now().Before(rs.RateLimitedUntil) {
		return limited(rs.RateLimitedUntil)
	}
	token := ""
	if rs.TokenSealed != "" {
		if s.box == nil {
			return fail(stageDownload, "", "the stored GitHub token cannot be read; set it again")
		}
		b, err := s.box.Open(rs.TokenSealed, releaseAAD(site.ID))
		if err != nil {
			return fail(stageDownload, "", "the stored GitHub token cannot be read; set it again")
		}
		token = string(b)
	}
	rel, etag, notModified, err := s.gh.latest(ctx, rs.Repo, rs.ETag, token)
	if ctx.Err() != nil {
		return checkOutcome{}
	}
	var rle *rateLimitError
	switch {
	case errors.As(err, &rle):
		return limited(rle.until)
	case err != nil:
		return fail(stageDownload, "", err.Error())
	case notModified:
		return checkOutcome{CheckResult: CheckResult{Result: ResultNotModified}}
	}
	var asset *ghAsset
	for i := range rel.Assets {
		if rel.Assets[i].Name == rs.AssetName {
			asset = &rel.Assets[i]
			break
		}
	}
	key := rel.TagName
	if asset != nil {
		key += "#" + strconv.FormatInt(asset.ID, 10)
	}
	out := func(o checkOutcome) checkOutcome { o.Tag = rel.TagName; return o }
	switch {
	case key == rs.DeployedKey:
		return out(checkOutcome{CheckResult: CheckResult{Result: ResultUnchanged}, etag: etag, key: key})
	case !manual && key == rs.FailedKey && rs.Failures >= maxReleaseFailures:
		return out(checkOutcome{CheckResult: CheckResult{Result: ResultSkipped, Error: rs.LastError}, key: key})
	case asset == nil:
		return out(fail(stageDownload, key, fmt.Sprintf("the release %q has no asset named %q", rel.TagName, rs.AssetName)))
	case asset.State != "uploaded":
		o := fail(stageDownload, key, "the asset is not completely uploaded yet; the next check tries again")
		o.pending = true // the upload usually finishes soon after the release was published; a stuck one is skipped
		return out(o)
	case asset.Size > MaxUploadBytes:
		return out(fail(stageDownload, key, "the asset is larger than 256 MiB"))
	}
	v, stage, err := s.deployRelease(ctx, a, site, rs, rel, *asset, token)
	switch {
	case v.ID != "":
		// stored (a failed `current` switch is logged and repaired at the next start)
		return out(checkOutcome{CheckResult: CheckResult{Result: ResultDeployed, Version: &v}, etag: etag, key: key})
	case ctx.Err() != nil:
		return checkOutcome{}
	case errors.As(err, &rle):
		return out(limited(rle.until)) // the asset request hit a rate limit or the budget
	case errors.Is(err, ErrDeployInProgress) || errors.Is(err, ErrBusy):
		o := fail(stage, key, "another deploy was running; the next check tries again")
		o.transient = true
		return out(o)
	}
	return out(fail(stage, key, s.deployErrText(site.ID, err)))
}

// deployRelease downloads the asset into a spool file under .tmp, verifies its digest and stores it through the
// deploy pipeline (claim, slot, extract, activate). The spool file is removed on every path.
func (s *Service) deployRelease(ctx context.Context, a Actor, site Site, rs ReleaseSource, rel ghRelease, asset ghAsset, token string) (v Version, stage string, err error) {
	stage = stageDownload
	release, err := s.claim(site.ID)
	if err != nil {
		return Version{}, stage, err
	}
	defer release()
	if !s.takeSlot() {
		return Version{}, stage, ErrBusy
	}
	defer s.freeSlot()
	defer func() { s.countDeploy(SourceRelease, err) }()
	if site, err = s.repo.Get(ctx, s.st.DB, site.ID); err != nil {
		return Version{}, stage, err
	}
	if err := os.MkdirAll(s.files.tmp(), 0o700); err != nil {
		return Version{}, stage, storageErr(fmt.Errorf("sites: create %s: %w", s.files.tmp(), err))
	}
	f, err := os.OpenFile(filepath.Join(s.files.tmp(), rand.Text()+".download"), os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return Version{}, stage, storageErr(fmt.Errorf("sites: spool: %w", err))
	}
	defer func() {
		f.Close()
		os.Remove(f.Name())
	}()
	h := sha256.New()
	if err := s.gh.download(ctx, rs.Repo, asset.ID, token, io.MultiWriter(f, h)); err != nil {
		return Version{}, stage, err
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if asset.Digest != nil {
		if want, ok := strings.CutPrefix(*asset.Digest, "sha256:"); ok && !strings.EqualFold(want, sum) {
			return Version{}, stage, &ghError{"the asset does not match its SHA-256 digest"}
		}
	}
	size, err := f.Seek(0, io.SeekEnd)
	if err == nil {
		_, err = f.Seek(0, io.SeekStart)
	}
	if err != nil {
		return Version{}, stage, fmt.Errorf("sites: spool: %w", err)
	}
	res, stage, err := s.storeVersion(ctx, a, site, f, size, sum, DeployOptions{
		Source: SourceRelease, SourceRef: rel.TagName, Label: releaseLabel(rel), Activate: rs.AutoActivate,
	})
	return res.Version, stage, err
}

// releaseLabel is the release name, else the tag, when it is a valid label.
func releaseLabel(rel ghRelease) string {
	for _, l := range []string{rel.Name, rel.TagName} {
		if l != "" && ValidateLabel(l) == nil {
			return l
		}
	}
	return ""
}

// deployErrText is the plain-text reason of a failed release deploy (no URL, no token).
func (s *Service) deployErrText(siteID string, err error) string {
	var (
		ae  *ArchiveError
		ge  *ghError
		mbe *http.MaxBytesError
	)
	switch {
	case errors.As(err, &ae):
		return ae.Reason
	case errors.As(err, &ge):
		return ge.msg
	case errors.As(err, &mbe):
		return "the asset is larger than 256 MiB"
	case errors.Is(err, ErrStorageFull):
		return "the disk is full"
	}
	s.log.Error("deploying a GitHub release failed", "site", siteID, "error", err)
	return "storing the version failed (see the npme log)"
}

func (s *Service) publishFailed(ctx context.Context, site Site, o checkOutcome) {
	var hostIDs []string
	hl, err := s.hosts.ListHosts(ctx)
	if err != nil {
		s.log.Warn("listing the hosts of a site failed", "site", site.ID, "error", err)
	}
	for _, h := range hl {
		if serves(h, site.ID) {
			hostIDs = append(hostIDs, h.ID)
		}
	}
	what := "The GitHub release"
	if o.Tag != "" {
		what += " " + o.Tag
	}
	s.events.Publish(events.Event{
		Type: events.SiteDeployFailed, Key: site.ID, HostIDs: hostIDs,
		Title:   "Site deploy failed: " + site.Name,
		Message: fmt.Sprintf("%s of %s could not be deployed (%s): %s.", what, site.Name, o.stage, o.Error),
		Fields: map[string]string{
			"site_id": site.ID, "site_name": site.Name, "source": string(SourceRelease), "source_ref": o.Tag,
			"stage": o.stage, "error": o.Error,
		},
		Path: "/sites/" + site.ID,
		Time: s.now(),
	})
}

// saveCheck stores the outcome on the current row. When the repository, asset name or token changed during the
// check (or the source was deleted), the outcome is dropped.
func (s *Service) saveCheck(ctx context.Context, rs ReleaseSource, o checkOutcome) error {
	s.relMu.Lock()
	defer s.relMu.Unlock()
	now := s.stamp()
	return s.write(ctx, false, func(tx *sql.Tx) error {
		cur, ok, err := s.repo.ReleaseSource(ctx, tx, rs.SiteID)
		if err != nil || !ok {
			return err
		}
		if cur.Repo != rs.Repo || cur.AssetName != rs.AssetName || cur.TokenSealed != rs.TokenSealed {
			return nil
		}
		cur.LastCheckAt, cur.LastResult = now, o.Result
		cur.NextCheckAt = now.Add(time.Duration(cur.IntervalMinutes) * time.Minute)
		if o.etag != "" {
			cur.ETag = o.etag
		}
		switch o.Result {
		case ResultNotModified, ResultUnchanged:
			cur.LastError = ""
		case ResultDeployed:
			cur.DeployedKey, cur.FailedKey, cur.Failures, cur.LastError = o.key, "", 0, ""
		case ResultFailed:
			cur.LastError = o.Error
			// no key (the release could not be read): the skip of a failing release stays as it is
			if !o.transient && o.key != "" {
				if cur.FailedKey == o.key {
					cur.Failures++
				} else {
					cur.FailedKey, cur.Failures = o.key, 1
				}
			}
		case ResultRateLimited:
			cur.LastError = o.Error
			cur.RateLimitedUntil = time.UnixMilli(o.until.UnixMilli()).UTC()
			cur.NextCheckAt = later(cur.NextCheckAt, cur.RateLimitedUntil)
		}
		return s.repo.PutReleaseSource(ctx, tx, cur)
	})
}
