package backup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

var (
	// ErrBusy: another backup or restore preparation is running (409 backup_busy).
	ErrBusy = errors.New("backup: another backup or restore is running")
	// ErrNotPrepared: the restore of this backup is not prepared (or its stage expired).
	ErrNotPrepared = errors.New("backup: no prepared restore for this backup")
	// ErrNoAnalytics: the restore asks for analytics but the backup has none.
	ErrNoAnalytics = errors.New("backup: this backup has no analytics data")
	// ErrClaimed: the restore before the claim found an admin account (409 already_claimed).
	ErrClaimed = errors.New("backup: the instance has an admin account")
)

// claimedMessage is the restore error when the instance got an admin while the restore before the claim ran.
const claimedMessage = "this instance got an admin account while the backup was uploaded; log in and restore the backup on the Backups page"

const (
	stageTTL        = time.Hour
	tickEvery       = 30 * time.Second
	bytesEvery      = 10 * time.Minute
	shutdownMessage = "interrupted by shutdown"
)

// Actor is who asked for an operation (audit).
type Actor struct {
	Principal authz.Principal
	IP        string
}

// Options are the dependencies of the Service. Audit, Events, Metrics, Restart and Log may be nil.
type Options struct {
	Engine  *Engine
	Store   *store.Store
	Audit   *audit.Logger
	Events  events.Publisher
	Metrics *metrics.Metrics
	// Restart ends this server run so that npme applies the pending restore; it runs about a second after the
	// restore job wrote pending.json.
	Restart func()
	// Box seals the secrets of the remote target (P18); nil = no remote target can be saved.
	Box *secretbox.Box
	// Orphans measures and removes the app folders a restore moved aside (P18); nil = plain file operations.
	Orphans OrphanFiles
	// Claimed reports whether the instance has an admin account: the restore before the claim checks it again after
	// the upload and before its automatic confirm. nil = not checked.
	Claimed func(context.Context) (bool, error)
	Now     func() time.Time
	Log     *slog.Logger
}

// RestoreStatus is the progress of a UI restore. State: none | preparing | ready | restarting | failed.
type RestoreStatus struct {
	State     string
	Backup    string
	Error     string
	Summary   *Summary
	ExpiresAt time.Time
}

// Service runs backups, the schedule and the restore flow. One backup or restore job runs at a time.
type Service struct {
	o            Options
	started      time.Time
	restartDelay time.Duration

	base   context.Context // ends when Run returns
	cancel context.CancelFunc
	wg     sync.WaitGroup
	wake   chan struct{}

	mu           sync.Mutex
	busy         bool
	runName      string
	runKind      string
	restore      RestoreStatus
	stage        *Stage
	lastSchedTry time.Time
	tests        []time.Time // connection tests of the last minute
	fetch        FetchStatus // the last download of a remote backup
}

// NewService creates the service and sets the metrics from the stored state.
func NewService(o Options) *Service {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.Events == nil {
		o.Events = events.Nop{}
	}
	s := &Service{o: o, started: o.Now(), restartDelay: time.Second, wake: make(chan struct{}, 1),
		restore: RestoreStatus{State: "none"}}
	s.base, s.cancel = context.WithCancel(context.Background())
	if o.Metrics != nil {
		if st, err := s.loadState(context.Background()); err == nil {
			o.Metrics.BackupLastSuccess(st.LastSuccessAt, st.LastSizeBytes)
		}
	}
	return s
}

func (s *Service) loadSettings(ctx context.Context) (Settings, error) {
	v, ok, err := s.o.Store.KVGet(ctx, SettingsKey)
	if err != nil {
		return Settings{}, err
	}
	if !ok {
		return DefaultSettings(), nil
	}
	var st Settings
	if err := json.Unmarshal([]byte(v), &st); err != nil || st.Validate() != nil {
		s.o.Log.Warn("backup: stored settings are invalid, using the defaults")
		return DefaultSettings(), nil
	}
	return st, nil
}

func (s *Service) loadState(ctx context.Context) (State, error) {
	v, ok, err := s.o.Store.KVGet(ctx, StateKey)
	if err != nil || !ok {
		return State{}, err
	}
	var st State
	if err := json.Unmarshal([]byte(v), &st); err != nil {
		return State{}, nil
	}
	return st, nil
}

func (s *Service) saveState(ctx context.Context, f func(*State)) {
	st, _ := s.loadState(ctx)
	f(&st)
	b, _ := json.Marshal(st)
	if err := s.o.Store.KVSet(ctx, StateKey, string(b)); err != nil {
		s.o.Log.Warn("backup: store the state", "err", err)
	}
}

// Settings returns the schedule, the state of the last backups and the last applied restore.
func (s *Service) Settings(ctx context.Context) (Settings, State, Result, error) {
	set, err := s.loadSettings(ctx)
	if err != nil {
		return Settings{}, State{}, Result{}, err
	}
	st, err := s.loadState(ctx)
	if err != nil {
		return Settings{}, State{}, Result{}, err
	}
	var res Result
	v, ok, err := s.o.Store.KVGet(ctx, LastRestoreKey)
	if err != nil {
		return Settings{}, State{}, Result{}, err
	}
	if ok {
		_ = json.Unmarshal([]byte(v), &res)
	}
	return set, st, res, nil
}

// UpdateSettings validates and stores the settings and keeps the stored remote secrets. A dry run only validates.
func (s *Service) UpdateSettings(ctx context.Context, a Actor, in Settings, dryRun bool) (Settings, error) {
	return s.UpdateSettingsSecrets(ctx, a, in, nil, dryRun)
}

// UpdateSettingsSecrets validates and stores the schedule and the remote target; sec changes the remote secrets (nil
// keeps them; they are kept only while the target stays the same server). A dry run only validates.
func (s *Service) UpdateSettingsSecrets(ctx context.Context, a Actor, in Settings, sec *RemoteSecretsInput, dryRun bool) (Settings, error) {
	if in.Remote.Type == "" {
		in.Remote.Type = RemoteOff
	}
	if !in.Remote.On() {
		in.Remote = RemoteSettings{Type: RemoteOff}
	}
	if err := in.Validate(); err != nil {
		return Settings{}, err
	}
	before, err := s.loadSettings(ctx)
	if err != nil {
		return Settings{}, err
	}
	stored, err := s.loadRemoteSecrets(ctx)
	if err != nil && !errors.Is(err, errNoBox) {
		return Settings{}, err
	}
	secrets, changed := mergeSecrets(stored, before.Remote, in.Remote, sec)
	if err := checkSecrets(in.Remote, secrets); err != nil {
		return Settings{}, err
	}
	if in.Remote.On() && s.o.Box == nil {
		return Settings{}, errNoBox
	}
	if dryRun {
		return in, nil
	}
	if len(changed) > 0 {
		if err := s.saveRemoteSecrets(ctx, secrets); err != nil {
			return Settings{}, err
		}
	}
	b, _ := json.Marshal(in)
	if err := s.o.Store.KVSet(ctx, SettingsKey, string(b)); err != nil {
		return Settings{}, err
	}
	details := map[string]any{"before": before, "after": in}
	if len(changed) > 0 {
		details["secrets_changed"] = changed // names only
	}
	s.record(ctx, a.Principal, a.IP, "settings.backups_updated", "settings", "backups", details)
	select {
	case s.wake <- struct{}{}:
	default:
	}
	return in, nil
}

func (s *Service) record(ctx context.Context, p authz.Principal, ip, action, kind, id string, d map[string]any) {
	if s.o.Audit == nil {
		return
	}
	if err := s.o.Audit.Record(context.WithoutCancel(ctx), p, ip, action, kind, id, d); err != nil {
		s.o.Log.Warn("backup: audit", "action", action, "err", err)
	}
}

func (s *Service) take(kind, name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.busy {
		return false
	}
	s.busy, s.runKind, s.runName = true, kind, name
	return true
}

func (s *Service) release() {
	s.mu.Lock()
	s.busy, s.runKind, s.runName = false, "", ""
	s.mu.Unlock()
}

// Running reports the backup or restore job that holds the busy slot (name is empty for a restore job).
func (s *Service) Running() (name string, kind string, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.runName, s.runKind, s.busy
}

var systemActor = Actor{Principal: authz.Principal{Kind: authz.PrincipalSystem, Label: "backup scheduler"}, IP: "local"}

// Start begins a backup in the background and returns the running entry (Name may get a -2 suffix when the file is
// written). A dry run only checks the free space (ErrStorageFull) and returns Info{}. o.Kind is manual.
func (s *Service) Start(ctx context.Context, a Actor, o CreateOptions) (Info, error) {
	if o.DryRun {
		_, err := s.o.Engine.Create(ctx, o)
		return Info{}, err
	}
	return s.start(a, o)
}

func (s *Service) start(a Actor, o CreateOptions) (Info, error) {
	created := s.o.Now().UTC().Truncate(time.Second)
	o.CreatedAt = created // the file gets the name returned here (Create runs later, maybe in the next second)
	name := "npme-" + created.Format(nameTimeLayout) + "-" + o.Kind + Ext
	if !s.take(o.Kind, name) {
		return Info{}, ErrBusy
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer s.release()
		s.runBackup(a, o)
	}()
	return Info{Name: name, Kind: o.Kind, CreatedAt: created}, nil
}

// runBackup writes one backup and records the outcome (state, metrics, event, audit, retention).
func (s *Service) runBackup(a Actor, o CreateOptions) {
	ctx := s.base
	info, err := s.o.Engine.Create(ctx, o)
	preRestore := o.Kind == "pre_restore"
	now := s.o.Now().UTC()
	if err != nil {
		if ctx.Err() != nil {
			if !preRestore {
				s.saveState(context.WithoutCancel(ctx), func(st *State) { st.LastAttemptAt, st.LastError = now, shutdownMessage })
			}
			return
		}
		s.o.Log.Warn("backup failed", "kind", o.Kind, "err", err)
		if s.o.Metrics != nil {
			s.o.Metrics.BackupRun(o.Kind, "failed")
		}
		if !preRestore {
			msg := shortError(err)
			s.saveState(ctx, func(st *State) { st.LastAttemptAt, st.LastError = now, msg })
			s.o.Events.Publish(events.Event{Type: events.BackupFailed, Key: "backup",
				Title: "Backup failed", Message: fmt.Sprintf("The %s backup failed: %s", o.Kind, msg),
				Fields: map[string]string{"kind": o.Kind, "error": msg, "stage": "backup"}, Path: "/backups"})
		}
		return
	}
	s.finished(a, o, info, now)
	if o.Kind == "manual" || o.Kind == "scheduled" {
		s.copyToRemote(ctx, info) // P18: the job keeps the busy slot until the copy is done
	}
}

// finished records a successful backup.
func (s *Service) finished(a Actor, o CreateOptions, info Info, now time.Time) {
	ctx := s.base
	if s.o.Metrics != nil {
		s.o.Metrics.BackupRun(o.Kind, "success")
	}
	s.record(ctx, a.Principal, a.IP, "backup.created", "backup", info.Name, map[string]any{
		"name": info.Name, "kind": info.Kind, "size_bytes": info.SizeBytes, "include_analytics": info.IncludesAnalytics,
		"include_apps": info.IncludesApps})
	if o.Kind != "pre_restore" {
		s.saveState(ctx, func(st *State) {
			st.LastSuccessAt, st.LastAttemptAt, st.LastName, st.LastSizeBytes, st.LastError = now, now, info.Name, info.SizeBytes, ""
		})
		if s.o.Metrics != nil {
			s.o.Metrics.BackupLastSuccess(now, info.SizeBytes)
		}
		s.o.Events.Resolve(events.BackupFailed, "backup")
	}
	if o.Kind == "scheduled" {
		if set, err := s.loadSettings(ctx); err == nil {
			gone, err := s.o.Engine.Prune(set.Keep, info.Name)
			if err != nil {
				s.o.Log.Warn("backup: retention", "err", err)
			}
			for _, n := range gone {
				s.record(ctx, systemActor.Principal, "local", "backup.deleted", "backup", n,
					map[string]any{"name": n, "reason": "retention"})
			}
		}
	}
	s.refreshBytes()
}

// shortError is the error text for state and events: no file paths, at most 200 characters.
func shortError(err error) string {
	var pe *fs.PathError
	switch {
	case errors.Is(err, ErrStorageFull):
		return "not enough free disk space"
	case errors.As(err, &pe):
		err = pe.Err
	}
	t := err.Error()
	if r := []rune(t); len(r) > 200 {
		t = string(r[:200]) + "..."
	}
	return t
}

func (s *Service) refreshBytes() {
	if s.o.Metrics == nil {
		return
	}
	if n, err := s.o.Engine.TotalBytes(); err == nil {
		s.o.Metrics.BackupsBytes(n)
	}
}

// List returns all backups, newest first.
func (s *Service) List() ([]Info, error) { return s.o.Engine.List() }

// Get returns one backup (ErrNotFound).
func (s *Service) Get(name string) (Info, error) { return s.o.Engine.Get(name) }

// Delete removes a backup. A dry run only checks that it exists.
func (s *Service) Delete(ctx context.Context, a Actor, name string, dryRun bool) (Info, error) {
	info, err := s.o.Engine.Get(name)
	if err != nil || dryRun {
		return info, err
	}
	if err := s.o.Engine.Delete(name); err != nil {
		return Info{}, err
	}
	s.record(ctx, a.Principal, a.IP, "backup.deleted", "backup", name, map[string]any{"name": name, "kind": info.Kind})
	s.refreshBytes()
	return info, nil
}

// Upload stores an uploaded backup: spool in <backup dir>/.tmp, Validate with the master key, adopt as `uploaded`.
// size is the Content-Length (<= 0 = unknown); the folder needs size + 256 MiB free. Errors: ErrStorageFull,
// ErrInvalid, ErrKeyMismatch, ErrVersionUnsupported (the service errors Task 7 maps to storage_full,
// backup_invalid, backup_key_mismatch, backup_version_unsupported).
func (s *Service) Upload(ctx context.Context, a Actor, r io.Reader, size int64) (Info, error) {
	e := s.o.Engine
	if err := e.ensureDirs(); err != nil {
		return Info{}, err
	}
	free, err := e.free(e.Paths.BackupDir)
	if err != nil {
		return Info{}, fmt.Errorf("read free disk space: %w", err)
	}
	if size < 0 {
		size = 0
	}
	if free < size+minFreeBytes {
		return Info{}, ErrStorageFull
	}
	tmp := filepath.Join(e.tmpDir(), "upload-"+uuid.NewString()+".part")
	f, err := os.OpenFile(tmp, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return Info{}, err
	}
	adopted := false
	defer func() {
		_ = f.Close()
		if !adopted {
			_ = os.Remove(tmp)
		}
	}()
	if _, err := io.Copy(f, ctxReader{ctx, r}); err != nil {
		return Info{}, storageErr(err)
	}
	if err := f.Sync(); err != nil {
		return Info{}, storageErr(err)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return Info{}, err
	}
	m, err := Validate(f, e.MasterKey)
	if err != nil {
		return Info{}, err
	}
	info, err := e.Adopt(tmp, m)
	if err != nil {
		return Info{}, storageErr(err)
	}
	adopted = true
	s.record(ctx, a.Principal, a.IP, "backup.uploaded", "backup", info.Name,
		map[string]any{"name": info.Name, "size_bytes": info.SizeBytes})
	s.refreshBytes()
	return info, nil
}

// Open opens a backup file for download. The caller closes it.
func (s *Service) Open(ctx context.Context, a Actor, name string) (io.ReadCloser, Info, error) {
	info, err := s.o.Engine.Get(name)
	if err != nil {
		return nil, Info{}, err
	}
	p, err := s.o.Engine.Path(name)
	if err != nil {
		return nil, Info{}, err
	}
	f, err := os.Open(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, Info{}, ErrNotFound
	}
	if err != nil {
		return nil, Info{}, err
	}
	s.record(ctx, a.Principal, a.IP, "backup.downloaded", "backup", name, map[string]any{"name": name})
	return f, info, nil
}

// PrepareRestore unpacks a backup into a stage in the background. RestoreStatus shows the progress.
func (s *Service) PrepareRestore(ctx context.Context, a Actor, name string) error {
	return s.prepare(a, name, nil)
}

// autoConfirm makes prepare confirm the restore at once when the stage is ready (the restore before the claim).
type autoConfirm struct{ includeAnalytics bool }

func (s *Service) prepare(a Actor, name string, auto *autoConfirm) error {
	if _, err := s.o.Engine.Get(name); err != nil {
		return err
	}
	if !s.take("restore", "") {
		return ErrBusy
	}
	s.mu.Lock()
	old := s.stage
	s.stage = nil
	s.restore = RestoreStatus{State: "preparing", Backup: name}
	s.mu.Unlock()
	_ = s.o.Engine.DiscardStage(old)
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		released := false
		defer func() {
			if !released {
				s.release()
			}
		}()
		st, err := s.o.Engine.Prepare(s.base, name)
		if err == nil {
			if st.Summary.AppsMovedAside, err = s.o.Engine.AppsNotInBackup(s.base, s.o.Store, st); err != nil {
				_ = s.o.Engine.DiscardStage(st)
			}
		}
		s.mu.Lock()
		if err != nil {
			msg := shortError(err)
			if errors.Is(err, ErrKeyMismatch) {
				msg = "the master key of this instance does not open this backup"
			}
			if s.base.Err() != nil {
				msg = shutdownMessage
			}
			s.restore = RestoreStatus{State: "failed", Backup: name, Error: msg}
			s.mu.Unlock()
			return
		}
		sum := st.Summary
		s.stage = st
		s.restore = RestoreStatus{State: "ready", Backup: name, Summary: &sum, ExpiresAt: s.o.Now().Add(stageTTL)}
		s.mu.Unlock()
		if auto != nil {
			s.release() // ConfirmRestore takes the slot again and keeps it while npme restarts
			released = true
			if err := s.checkUnclaimed(s.base); err != nil {
				s.mu.Lock()
				if s.stage == st {
					s.stage = nil
				}
				s.restore = RestoreStatus{State: "failed", Backup: name, Error: claimedMessage}
				s.mu.Unlock()
				_ = s.o.Engine.DiscardStage(st)
				return
			}
			if _, err := s.ConfirmRestore(s.base, a, name, auto.includeAnalytics && sum.HasAnalytics, false); err != nil {
				s.mu.Lock()
				s.restore = RestoreStatus{State: "failed", Backup: name, Error: shortError(err)}
				s.mu.Unlock()
			}
		}
	}()
	return nil
}

// RestoreStatus returns the restore progress; an expired stage is removed first.
func (s *Service) RestoreStatus() RestoreStatus {
	s.expire()
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.restore
}

func (s *Service) expire() {
	s.mu.Lock()
	var st *Stage
	if s.restore.State == "ready" && !s.o.Now().Before(s.restore.ExpiresAt) {
		st, s.stage, s.restore = s.stage, nil, RestoreStatus{State: "none"}
	}
	s.mu.Unlock()
	_ = s.o.Engine.DiscardStage(st)
}

// ConfirmRestore starts the restore of the prepared backup (F6): it takes the busy slot and answers at once; a
// background job makes the pre_restore backup, writes pending.json, audits and calls Restart. A dry run only
// checks. Errors: ErrNotPrepared, ErrNoAnalytics, ErrBusy.
func (s *Service) ConfirmRestore(ctx context.Context, a Actor, name string, includeAnalytics, dryRun bool) (Summary, error) {
	s.expire()
	s.mu.Lock()
	if s.restore.State != "ready" || s.restore.Backup != name || s.stage == nil {
		s.mu.Unlock()
		return Summary{}, ErrNotPrepared
	}
	sum, stage := *s.restore.Summary, s.stage
	busy := s.busy
	s.mu.Unlock()
	if includeAnalytics && !sum.HasAnalytics {
		return Summary{}, ErrNoAnalytics
	}
	if dryRun {
		if busy {
			return Summary{}, ErrBusy
		}
		return sum, nil
	}
	if !s.take("restore", "") {
		return Summary{}, ErrBusy
	}
	s.mu.Lock()
	s.restore.State = "restarting"
	s.mu.Unlock()
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.restoreJob(a, name, stage, includeAnalytics)
	}()
	return sum, nil
}

// restoreJob runs after ConfirmRestore. It keeps the busy slot when it succeeds (npme restarts).
func (s *Service) restoreJob(a Actor, name string, stage *Stage, includeAnalytics bool) {
	fail := func(msg string) {
		_ = s.o.Engine.DiscardStage(stage)
		s.mu.Lock()
		s.stage = nil
		s.restore = RestoreStatus{State: "failed", Backup: name, Error: msg}
		s.mu.Unlock()
		s.release()
	}
	pre, err := s.o.Engine.Create(s.base, CreateOptions{Kind: "pre_restore", IncludeAnalytics: includeAnalytics})
	if err != nil {
		msg := "the safety backup failed: " + shortError(err)
		if s.base.Err() != nil {
			msg = shutdownMessage
		} else if s.o.Metrics != nil {
			s.o.Metrics.BackupRun("pre_restore", "failed")
		}
		s.o.Log.Warn("restore: safety backup failed", "err", err)
		fail(msg)
		return
	}
	if s.o.Metrics != nil {
		s.o.Metrics.BackupRun("pre_restore", "success")
	}
	s.record(s.base, a.Principal, a.IP, "backup.created", "backup", pre.Name, map[string]any{
		"name": pre.Name, "kind": pre.Kind, "size_bytes": pre.SizeBytes, "include_analytics": pre.IncludesAnalytics})
	id := a.Principal.UserID
	if id == "" {
		id = a.Principal.TokenID
	}
	err = s.o.Engine.WritePending(Pending{StageID: stage.ID, Backup: name, PreRestore: pre.Name,
		IncludeAnalytics: includeAnalytics, ActorKind: string(a.Principal.Kind), ActorID: id,
		ActorLabel: a.Principal.Label, IP: a.IP, RequestedAt: s.o.Now().UTC()})
	if err != nil {
		s.o.Log.Warn("restore: write pending", "err", err)
		fail("could not schedule the restore: " + shortError(err))
		return
	}
	s.record(s.base, a.Principal, a.IP, "backup.restore_requested", "backup", name, map[string]any{
		"name": name, "include_analytics": includeAnalytics, "pre_restore": pre.Name})
	s.refreshBytes()
	if s.o.Restart != nil {
		time.AfterFunc(s.restartDelay, s.o.Restart)
	}
}

// CancelRestore discards a prepared (or failed) restore. It is ErrBusy while preparing or restarting.
func (s *Service) CancelRestore() error {
	s.mu.Lock()
	switch s.restore.State {
	case "preparing", "restarting":
		s.mu.Unlock()
		return ErrBusy
	}
	st := s.stage
	s.stage, s.restore = nil, RestoreStatus{State: "none"}
	s.mu.Unlock()
	return s.o.Engine.DiscardStage(st)
}

// Run runs the schedule until ctx ends; then it cancels running jobs (they remove their part files and record
// "interrupted by shutdown") and waits for them. An unconfirmed stage stays on disk until ApplyPending removes it at
// the next start. The server calls Engine.CleanTmp once before it serves; Run calls it again every 10 minutes, so a
// spool a crashed backup left (plaintext table data) is gone within 6 h (the age rule protects running jobs).
func (s *Service) Run(ctx context.Context) {
	s.refreshBytes()
	tick := time.NewTicker(tickEvery)
	bytes := time.NewTicker(bytesEvery)
	defer tick.Stop()
	defer bytes.Stop()
	for {
		select {
		case <-ctx.Done():
			s.cancel()
			s.wg.Wait()
			return
		case <-bytes.C:
			s.refreshBytes()
			if err := s.o.Engine.CleanTmp(); err != nil {
				s.o.Log.Warn("backup: remove old spool files", "err", err)
			}
		case <-tick.C:
			s.expire()
			s.schedule()
		case <-s.wake:
			s.schedule()
		}
	}
}

// schedule starts a scheduled backup when one is due and nothing else runs.
func (s *Service) schedule() {
	set, err := s.loadSettings(s.base)
	if err != nil || set.Schedule == "off" {
		return
	}
	if _, _, busy := s.Running(); busy {
		return
	}
	now := s.o.Now()
	if nextRun(set, s.lastScheduled(), s.started, now).After(now) {
		return
	}
	s.mu.Lock()
	s.lastSchedTry = now
	s.mu.Unlock()
	if _, err := s.start(systemActor, CreateOptions{Kind: "scheduled", IncludeAnalytics: set.IncludeAnalytics, IncludeApps: set.IncludeApps}); err != nil && !errors.Is(err, ErrBusy) {
		s.o.Log.Warn("backup: start scheduled backup", "err", err)
	}
}

// lastScheduled is the newer of the newest scheduled backup file and the last scheduled attempt (a failed attempt
// counts, so a broken backup is not retried every tick).
func (s *Service) lastScheduled() time.Time {
	s.mu.Lock()
	t := s.lastSchedTry
	s.mu.Unlock()
	all, _ := s.o.Engine.List()
	for _, in := range all {
		if in.Kind == "scheduled" {
			// the time of the name, the order of List (the sidecar's created_at is never trusted)
			ts, _ := nameOrder(in.Name)
			if at, err := time.Parse(nameTimeLayout, ts); err == nil && at.After(t) {
				t = at
			}
			break
		}
	}
	return t
}

// Directory is the backup folder.
func (s *Service) Directory() string { return s.o.Engine.Paths.BackupDir }

// AnalyticsAvailable reports whether analytics storage runs (a backup can include it).
func (s *Service) AnalyticsAvailable() bool { return s.o.Engine.DB.AnalyticsEnabled }

// Space returns the bytes of all backup files and the free bytes of the backup folder.
func (s *Service) Space() (total, free int64, err error) {
	if total, err = s.o.Engine.TotalBytes(); err != nil {
		return 0, 0, err
	}
	free, err = s.o.Engine.free(s.Directory())
	return total, free, err
}

// Estimate returns the bytes a backup needs and the free bytes of the backup folder.
func (s *Service) Estimate(ctx context.Context, includeAnalytics bool) (Estimate, error) {
	return s.o.Engine.Estimate(ctx, includeAnalytics)
}

// EstimateWithApps is Estimate of a backup that may include the app files (P18).
func (s *Service) EstimateWithApps(ctx context.Context, includeAnalytics, includeApps bool) (Estimate, error) {
	return s.o.Engine.estimate(ctx, includeAnalytics, includeApps)
}

// AppsAvailable reports whether backups can include app files (apps mode is on and apps can run).
func (s *Service) AppsAvailable() bool { return s.o.Engine.Apps != nil }

// NextRun returns when the next scheduled backup is due; the zero time when the schedule is off.
func (s *Service) NextRun(ctx context.Context) (time.Time, error) {
	set, err := s.loadSettings(ctx)
	if err != nil {
		return time.Time{}, err
	}
	return nextRun(set, s.lastScheduled(), s.started, s.o.Now()), nil
}
