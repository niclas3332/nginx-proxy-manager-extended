package fleet

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/uptime"
)

// Limits of the fields of a status entry. Everything the status feeder sends is untrusted input: it is checked
// before it is stored and the snapshot is cleaned again when it is read (uptime.PublicSnapshot.Clean).
const (
	maxEntryName     = 100      // instance and monitor names (runes)
	maxSnapshotBytes = 64 << 10 // the JSON of one snapshot
)

var (
	entryIDRe    = regexp.MustCompile(`^[a-z0-9-]{1,64}$`) // like the uptime monitor IDs; "controller" too
	entryErrorRe = regexp.MustCompile(`^[a-z_]{1,64}$`)    // a problem code such as instance_offline

	// ErrStatusFeedInvalid: the status feeder sent a field outside its limits.
	ErrStatusFeedInvalid = errors.New("fleet: invalid status feed")
)

// StatusEntries stores the remote entries of the status pages of this instance in the fleet table
// fleet_status_entries (uptime.PageExtras). It is enabled while the role is not off: the table exists only then, so
// the entries vanish with the fleet tables when the instance leaves the fleet.
type StatusEntries struct {
	repo *fleetstore.Repo
	now  func() time.Time
}

// NewStatusEntries returns the store of remote status page entries; now is this instance's clock (nil = time.Now).
func NewStatusEntries(repo *fleetstore.Repo, now func() time.Time) *StatusEntries {
	if now == nil {
		now = time.Now
	}
	return &StatusEntries{repo: repo, now: now}
}

// Cleanup removes orphan entries (see fleetstore.Repo.DeleteOrphanStatusEntries). The server runs it at start, which
// is also the first start after a backup restore.
func (e *StatusEntries) Cleanup(ctx context.Context) (int64, error) {
	return e.repo.DeleteOrphanStatusEntries(ctx)
}

var _ uptime.PageExtras = (*StatusEntries)(nil)

// Enabled reports whether this instance is in a fleet (role controller or managed). A read error counts as off.
func (e *StatusEntries) Enabled(ctx context.Context) bool {
	role, err := e.repo.Role(ctx)
	return err == nil && role != RoleOff
}

// Save replaces the remote entries of the page inside tx (the uptime service validated them). An entry that names
// the same monitor as a stored one keeps the feeder's data (fleetstore.Repo.ReplaceStatusEntries).
func (e *StatusEntries) Save(ctx context.Context, tx *sql.Tx, pageID string, list []uptime.RemoteEntry) error {
	rows := make([]fleetstore.StatusEntry, len(list))
	for i, r := range list {
		rows[i] = fleetstore.StatusEntry{PageID: pageID, Position: r.Position, InstanceID: r.Instance, InstanceName: r.InstanceName,
			MonitorID: r.MonitorID, MonitorName: r.MonitorName, Label: r.Label}
	}
	return e.repo.ReplaceStatusEntries(ctx, tx, pageID, rows)
}

// Delete removes the remote entries of the page inside tx.
func (e *StatusEntries) Delete(ctx context.Context, tx *sql.Tx, pageID string) error {
	return e.repo.DeleteStatusEntries(ctx, tx, pageID)
}

// Load returns the remote entries of the pages. A stored snapshot that does not decode counts as never fetched;
// one that does is cleaned.
func (e *StatusEntries) Load(ctx context.Context, pageIDs []string) (map[string][]uptime.RemoteEntry, error) {
	rows, err := e.repo.StatusEntries(ctx, pageIDs)
	if err != nil {
		return nil, err
	}
	out := make(map[string][]uptime.RemoteEntry, len(pageIDs))
	for _, r := range rows {
		re := uptime.RemoteEntry{Position: r.Position, Instance: r.InstanceID, InstanceName: r.InstanceName, MonitorID: r.MonitorID,
			MonitorName: r.MonitorName, Label: r.Label, Error: r.Error}
		if r.Snapshot != "" && r.FetchedAt > 0 {
			var snap uptime.PublicSnapshot
			if json.Unmarshal([]byte(r.Snapshot), &snap) == nil {
				snap = snap.Clean()
				re.Snapshot, re.FetchedAt = &snap, time.UnixMilli(r.FetchedAt).UTC()
			}
		}
		out[r.PageID] = append(out[r.PageID], re)
	}
	return out, nil
}

// UpdateFeed stores what the status feeder found for one entry (see fleetstore.Repo.UpdateStatusFeed): the
// identity fields and the error of set and, with snap, the cleaned snapshot fetched at fetchedAt. Every field is
// checked first (ErrStatusFeedInvalid); a fetchedAt ahead of this instance's clock is clamped to it. It reports
// whether the row changed (false: the entry changed meanwhile).
func (e *StatusEntries) UpdateFeed(ctx context.Context, match, set fleetstore.StatusEntry, snap *uptime.PublicSnapshot, fetchedAt time.Time) (bool, error) {
	if err := checkFeed(set); err != nil {
		return false, err
	}
	if snap != nil {
		b, err := json.Marshal(snap.Clean())
		if err != nil {
			return false, err
		}
		if len(b) > maxSnapshotBytes || fetchedAt.IsZero() {
			return false, ErrStatusFeedInvalid
		}
		// a fetch time ahead of this instance's clock (another clock) would delay "data from": clamp it to now
		if now := e.now(); fetchedAt.After(now) {
			fetchedAt = now
		}
		set.Snapshot, set.FetchedAt = string(b), fetchedAt.UnixMilli()
	}
	return e.repo.UpdateStatusFeed(ctx, match, set, snap != nil)
}

// checkFeed checks the fields the feeder sets: IDs like monitor IDs, names of at most 100 characters without
// control characters, the error a problem code.
func checkFeed(set fleetstore.StatusEntry) error {
	for _, id := range []string{set.InstanceID, set.MonitorID} {
		if id != "" && !entryIDRe.MatchString(id) {
			return ErrStatusFeedInvalid
		}
	}
	for _, n := range []string{set.InstanceName, set.MonitorName} {
		if n == "" {
			continue
		}
		if !utf8.ValidString(n) || utf8.RuneCountInString(n) > maxEntryName || strings.ContainsFunc(n, unicode.IsControl) {
			return ErrStatusFeedInvalid
		}
	}
	if set.Error != "" && !entryErrorRe.MatchString(set.Error) {
		return ErrStatusFeedInvalid
	}
	return nil
}
