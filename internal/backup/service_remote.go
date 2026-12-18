package backup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
)

// Remote target of the backups (P18): settings in backup.settings (Settings.Remote), secrets sealed in kv
// backup.remote_secret (AAD backup_remote). After every successful manual or scheduled backup the file and its sidecar
// are copied there; the scheduled ones follow the same keep rule as the local files.

const (
	// RemoteSecretKey is the kv key of the sealed remote secrets.
	RemoteSecretKey = "backup.remote_secret"
	remoteAAD       = "backup_remote"
	uploadEventKey  = "backup:upload"
	testsPerMinute  = 10
)

var (
	// ErrRateLimited: too many connection tests.
	ErrRateLimited = errors.New("backup: too many connection tests")
	// ErrExists: a local backup has this name already.
	ErrExists = errors.New("backup: a local backup with this name exists")
	// ErrNoBox: the service has no secret box (tests, the OpenAPI export).
	errNoBox = errors.New("backup: secrets are not available")
)

// RemoteSecretsInput changes the remote secrets: nil keeps a stored value, "" clears it.
type RemoteSecretsInput struct {
	SecretKey, Password, PrivateKey *string
}

// RemoteSecretsSet says which secrets are stored (never their values).
type RemoteSecretsSet struct {
	SecretKey, Password, PrivateKey bool
}

func (s *Service) loadRemoteSecrets(ctx context.Context) (RemoteSecrets, error) {
	v, ok, err := s.o.Store.KVGet(ctx, RemoteSecretKey)
	if err != nil || !ok || v == "" {
		return RemoteSecrets{}, err
	}
	if s.o.Box == nil {
		return RemoteSecrets{}, errNoBox
	}
	b, err := s.o.Box.Open(v, remoteAAD)
	if err != nil {
		return RemoteSecrets{}, fmt.Errorf("backup: open the remote secrets: %w", err)
	}
	var sec RemoteSecrets
	if err := json.Unmarshal(b, &sec); err != nil {
		return RemoteSecrets{}, fmt.Errorf("backup: read the remote secrets: %w", err)
	}
	return sec, nil
}

// RemoteSecretsStored reports which remote secrets are stored.
func (s *Service) RemoteSecretsStored(ctx context.Context) RemoteSecretsSet {
	sec, err := s.loadRemoteSecrets(ctx)
	if err != nil {
		return RemoteSecretsSet{}
	}
	return RemoteSecretsSet{SecretKey: sec.SecretKey != "", Password: sec.Password != "", PrivateKey: sec.PrivateKey != ""}
}

// sameServer reports whether stored secrets still belong to the target in: same type and server.
func sameServer(a, b RemoteSettings) bool {
	if a.Type != b.Type {
		return false
	}
	switch a.Type {
	case RemoteS3:
		return a.Endpoint == b.Endpoint && a.AccessKeyID == b.AccessKeyID
	case RemoteSFTP:
		return a.Host == b.Host && a.User == b.User
	}
	return true
}

// mergeSecrets applies in to the stored secrets: they are kept only while the target is the same server.
func mergeSecrets(stored RemoteSecrets, before, after RemoteSettings, in *RemoteSecretsInput) (RemoteSecrets, []string) {
	out := stored
	if !sameServer(before, after) {
		out = RemoteSecrets{}
	}
	var changed []string
	if in != nil {
		for _, f := range []struct {
			name string
			v    *string
			dst  *string
		}{{"secret_key", in.SecretKey, &out.SecretKey}, {"password", in.Password, &out.Password}, {"private_key", in.PrivateKey, &out.PrivateKey}} {
			if f.v != nil {
				*f.dst = strings.TrimSpace(*f.v)
				changed = append(changed, f.name)
			}
		}
	}
	if !after.On() {
		out = RemoteSecrets{}
	}
	if out != stored {
		for _, n := range []string{"secret_key", "password", "private_key"} {
			if !slices.Contains(changed, n) {
				switch {
				case n == "secret_key" && out.SecretKey != stored.SecretKey,
					n == "password" && out.Password != stored.Password,
					n == "private_key" && out.PrivateKey != stored.PrivateKey:
					changed = append(changed, n)
				}
			}
		}
	}
	slices.Sort(changed)
	return out, changed
}

// checkSecrets checks that the target has what it needs to log in.
func checkSecrets(r RemoteSettings, sec RemoteSecrets) error {
	switch r.Type {
	case RemoteS3:
		if sec.SecretKey == "" {
			return fmt.Errorf("%w: remote.secret_key is required for S3", ErrInvalidSettings)
		}
	case RemoteSFTP:
		if sec.Password == "" && sec.PrivateKey == "" {
			return fmt.Errorf("%w: remote.password or remote.private_key is required for SFTP", ErrInvalidSettings)
		}
		if sec.PrivateKey != "" {
			if _, err := ssh.ParsePrivateKey([]byte(sec.PrivateKey)); err != nil {
				return fmt.Errorf("%w: remote.private_key must be an unencrypted OpenSSH or PEM private key", ErrInvalidSettings)
			}
		}
	}
	return nil
}

func (s *Service) saveRemoteSecrets(ctx context.Context, sec RemoteSecrets) error {
	if sec == (RemoteSecrets{}) {
		_, err := s.o.Store.DB.ExecContext(ctx, s.o.Store.Rebind(`DELETE FROM kv WHERE key = ?`), RemoteSecretKey)
		return err
	}
	if s.o.Box == nil {
		return errNoBox
	}
	b, err := json.Marshal(sec)
	if err != nil {
		return err
	}
	sealed, err := s.o.Box.Seal(b, remoteAAD)
	if err != nil {
		return err
	}
	return s.o.Store.KVSet(ctx, RemoteSecretKey, sealed)
}

// testAllowed is the limit of connection tests (10 per minute).
func (s *Service) testAllowed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.o.Now()
	keep := s.tests[:0]
	for _, t := range s.tests {
		if now.Sub(t) < time.Minute {
			keep = append(keep, t)
		}
	}
	s.tests = keep
	if len(s.tests) >= testsPerMinute {
		return false
	}
	s.tests = append(s.tests, now)
	return true
}

// TestRemote connects to the target r with the given secrets (merged with the stored ones like UpdateSettings) and
// lists its backups. For SFTP the result names the host key the server presented: a *HostKeyError when it is not the
// pinned one. ErrRateLimited after 10 tests in a minute.
func (s *Service) TestRemote(ctx context.Context, r RemoteSettings, in *RemoteSecretsInput) (files int, err error) {
	if !r.On() {
		return 0, ErrRemoteOff
	}
	pinned := r.HostKey
	r.HostKey = "" // validated without the key: the test shows it
	if err := r.Validate(); err != nil && !(r.Type == RemoteSFTP && strings.Contains(err.Error(), "host_key")) {
		return 0, err
	}
	r.HostKey = pinned
	cur, err := s.loadSettings(ctx)
	if err != nil {
		return 0, err
	}
	stored, err := s.loadRemoteSecrets(ctx)
	if err != nil {
		return 0, err
	}
	sec, _ := mergeSecrets(stored, cur.Remote, r, in)
	if err := checkSecrets(r, sec); err != nil {
		return 0, err
	}
	if !s.testAllowed() {
		return 0, ErrRateLimited
	}
	ctx, cancel := context.WithTimeout(ctx, 2*remoteTimeout)
	defer cancel()
	rem, err := OpenRemote(ctx, r, sec)
	if err != nil {
		return 0, err
	}
	defer rem.Close()
	list, err := rem.List(ctx)
	if err != nil {
		return 0, err
	}
	return len(list), nil
}

// openRemote opens the stored target (ErrRemoteOff when none is set).
func (s *Service) openRemote(ctx context.Context) (Remote, Settings, error) {
	set, err := s.loadSettings(ctx)
	if err != nil {
		return nil, Settings{}, err
	}
	if !set.Remote.On() {
		return nil, set, ErrRemoteOff
	}
	sec, err := s.loadRemoteSecrets(ctx)
	if err != nil {
		return nil, set, err
	}
	r, err := OpenRemote(ctx, set.Remote, sec)
	return r, set, err
}

// copyToRemote uploads a written backup and its sidecar to the remote target and, for a scheduled backup, deletes
// the scheduled remote backups beyond keep. A failure leaves the local backup alone: its sidecar says remote failed,
// state.last_upload_error says why and backup.failed (stage upload, key backup:upload) is published; the next
// successful upload resolves it. Called by the backup job, which holds the busy slot.
func (s *Service) copyToRemote(ctx context.Context, info Info) {
	set, err := s.loadSettings(ctx)
	if err != nil || !set.Remote.On() {
		return
	}
	err = s.upload(ctx, info, set)
	now := s.o.Now().UTC()
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		msg := shortError(err)
		s.o.Log.Warn("backup: copy to the remote target failed", "name", info.Name, "err", msg)
		s.o.Engine.setRemote(info.Name, "failed")
		s.saveState(ctx, func(st *State) { st.LastUploadError = msg })
		s.o.Events.Publish(events.Event{Type: events.BackupFailed, Key: uploadEventKey,
			Title: "Backup upload failed", Message: fmt.Sprintf("The %s backup %s was written, but its copy to the remote target failed: %s", info.Kind, info.Name, msg),
			Fields: map[string]string{"kind": info.Kind, "error": msg, "stage": "upload"}, Path: "/backups"})
		return
	}
	s.o.Engine.setRemote(info.Name, "uploaded")
	s.saveState(ctx, func(st *State) { st.LastUploadAt, st.LastUploadError = now, "" })
	s.o.Events.Resolve(events.BackupFailed, uploadEventKey)
	s.o.Log.Info("backup copied to the remote target", "name", info.Name, "type", set.Remote.Type)
}

func (s *Service) upload(ctx context.Context, info Info, set Settings) error {
	p, err := s.o.Engine.Path(info.Name)
	if err != nil {
		return err
	}
	sec, err := s.loadRemoteSecrets(ctx)
	if err != nil {
		return err
	}
	r, err := OpenRemote(ctx, set.Remote, sec)
	if err != nil {
		return err
	}
	defer r.Close()
	f, err := os.Open(p)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if err := r.Put(ctx, info.Name, ctxReader{ctx, f}, fi.Size()); err != nil {
		return err
	}
	if b, err := os.ReadFile(s.o.Engine.sidecarPath(info.Name)); err == nil {
		side := strings.TrimSuffix(info.Name, Ext) + ".json"
		if err := r.Put(ctx, side, strings.NewReader(string(b)), int64(len(b))); err != nil {
			return err
		}
	}
	if info.Kind == "scheduled" {
		s.pruneRemote(ctx, r, set.Keep, info.Name)
	}
	return nil
}

// pruneRemote deletes the scheduled remote backups beyond the newest keep (the one just written counts first, like
// Engine.Prune). Errors are only logged.
func (s *Service) pruneRemote(ctx context.Context, r Remote, keep int, written string) {
	list, err := r.List(ctx)
	if err != nil {
		s.o.Log.Warn("backup: remote retention: list", "err", err)
		return
	}
	n := 1 // written
	for _, f := range list {
		if f.Name == written || nameRe.FindStringSubmatch(f.Name)[2] != "scheduled" {
			continue
		}
		if n++; n <= max(keep, 1) {
			continue
		}
		if err := r.Delete(ctx, f.Name); err != nil {
			s.o.Log.Warn("backup: remote retention: delete", "name", f.Name, "err", err)
			continue
		}
		_ = r.Delete(ctx, strings.TrimSuffix(f.Name, Ext)+".json")
		s.record(ctx, systemActor.Principal, "local", "backup.deleted", "backup", f.Name,
			map[string]any{"name": f.Name, "reason": "retention", "location": "remote"})
	}
}

// RemoteBackup is a backup on the remote target and whether a local copy exists.
type RemoteBackup struct {
	RemoteFile
	Kind  string
	Local bool
}

// FetchStatus is the last download of a remote backup (state running, done or failed).
type FetchStatus struct {
	Name, State, Error string
	At                 time.Time
}

// ListRemote lists the backups on the remote target, newest first.
func (s *Service) ListRemote(ctx context.Context) ([]RemoteBackup, FetchStatus, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*remoteTimeout)
	defer cancel()
	r, _, err := s.openRemote(ctx)
	if err != nil {
		return nil, s.fetchStatus(), err
	}
	defer r.Close()
	list, err := r.List(ctx)
	if err != nil {
		return nil, s.fetchStatus(), err
	}
	out := make([]RemoteBackup, 0, len(list))
	for _, f := range list {
		_, lerr := s.o.Engine.Path(f.Name)
		out = append(out, RemoteBackup{RemoteFile: f, Kind: nameRe.FindStringSubmatch(f.Name)[2], Local: lerr == nil})
	}
	return out, s.fetchStatus(), nil
}

func (s *Service) fetchStatus() FetchStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.fetch
}

// FetchRemote downloads a remote backup into the backup folder in the background (busy slot, kind download): the file
// is checked with the master key and installed under its own name; then it restores like any local backup. Errors
// before the start: ErrNotFound (bad name), ErrExists, ErrBusy, ErrRemoteOff. A dry run only checks.
func (s *Service) FetchRemote(ctx context.Context, a Actor, name string, dryRun bool) error {
	if !nameRe.MatchString(name) {
		return ErrNotFound
	}
	if _, err := s.o.Engine.Path(name); err == nil {
		return ErrExists
	}
	set, err := s.loadSettings(ctx)
	if err != nil {
		return err
	}
	if !set.Remote.On() {
		return ErrRemoteOff
	}
	if dryRun {
		if _, _, busy := s.Running(); busy {
			return ErrBusy
		}
		return nil
	}
	if !s.take("download", name) {
		return ErrBusy
	}
	s.mu.Lock()
	s.fetch = FetchStatus{Name: name, State: "running", At: s.o.Now().UTC()}
	s.mu.Unlock()
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer s.release()
		err := s.fetchJob(s.base, name)
		st := FetchStatus{Name: name, State: "done", At: s.o.Now().UTC()}
		if err != nil {
			st.State, st.Error = "failed", shortError(err)
			if errors.Is(err, ErrKeyMismatch) {
				st.Error = "the master key of this instance does not open this backup"
			}
			s.o.Log.Warn("backup: download from the remote target failed", "name", name, "err", st.Error)
		} else {
			s.record(s.base, a.Principal, a.IP, "backup.downloaded_remote", "backup", name, map[string]any{"name": name})
			s.refreshBytes()
		}
		s.mu.Lock()
		s.fetch = st
		s.mu.Unlock()
	}()
	return nil
}

func (s *Service) fetchJob(ctx context.Context, name string) error {
	e := s.o.Engine
	if err := e.ensureDirs(); err != nil {
		return err
	}
	r, _, err := s.openRemote(ctx)
	if err != nil {
		return err
	}
	defer r.Close()
	list, err := r.List(ctx)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(list, func(f RemoteFile) bool { return f.Name == name })
	if i < 0 {
		return ErrNotFound
	}
	free, err := e.free(e.Paths.BackupDir)
	if err != nil {
		return err
	}
	if free < list[i].SizeBytes+minFreeBytes {
		return ErrStorageFull
	}
	tmp := filepath.Join(e.tmpDir(), "download-"+uuid.NewString()+".part")
	f, err := os.OpenFile(tmp, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	adopted := false
	defer func() {
		_ = f.Close()
		if !adopted {
			_ = os.Remove(tmp)
		}
	}()
	if err := r.Get(ctx, name, f); err != nil {
		return storageErr(err)
	}
	if err := f.Sync(); err != nil {
		return storageErr(err)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	m, err := Validate(f, e.MasterKey)
	if err != nil {
		return err
	}
	if err := e.adoptAs(tmp, name, m); err != nil {
		return err
	}
	adopted = true
	return nil
}

// adoptAs installs a validated download under its own name (it must not exist) with a new sidecar (remote uploaded).
func (e *Engine) adoptAs(tmpPath, name string, m Manifest) error {
	f, err := os.Open(tmpPath)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, err := io.Copy(h, f)
	_ = f.Close()
	if err != nil {
		return err
	}
	final := filepath.Join(e.Paths.BackupDir, name)
	ph, err := os.OpenFile(final, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if os.IsExist(err) {
			return ErrExists
		}
		return err
	}
	_ = ph.Close()
	if err := os.Rename(tmpPath, final); err != nil {
		_ = os.Remove(final)
		return err
	}
	if err := syncDir(e.Paths.BackupDir); err != nil {
		e.log().Warn("backup: sync the backup folder", "err", err)
	}
	kind := nameRe.FindStringSubmatch(name)[2]
	info := Info{Name: name, Kind: kind, CreatedAt: m.CreatedAt.UTC().Truncate(time.Second), SizeBytes: n,
		SHA256: hex.EncodeToString(h.Sum(nil)), NPMEVersion: m.NPMEVersion, ConfigSchema: m.ConfigSchema,
		AnalyticsSchema: m.AnalyticsSchema, IncludesAnalytics: m.AnalyticsSchema > 0, Sites: m.Sites,
		IncludesApps: m.Apps.Apps > 0, Apps: m.Apps, Notes: firstNotes(m.Missing), Remote: "uploaded", Valid: true}
	if err := e.writeSidecar(info); err != nil {
		e.log().Warn("backup: write listing file failed", "name", name, "err", err)
	}
	return nil
}

// setRemote stores the remote state of a backup in its sidecar (a missing or unreadable sidecar is left alone).
func (e *Engine) setRemote(name, state string) {
	b, err := os.ReadFile(e.sidecarPath(name))
	if err != nil {
		return
	}
	var info Info
	if json.Unmarshal(b, &info) != nil {
		return
	}
	info.Remote = state
	if err := e.writeSidecar(info); err != nil {
		e.log().Warn("backup: write listing file failed", "name", name, "err", err)
	}
}
