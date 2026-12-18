package backup

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

var (
	// ErrLocked: another npme process (serve or restore) holds <data>/npme.lock.
	ErrLocked = errors.New("backup: npme is running")
	// ErrLockUnsupported: the file system of the data folder has no flock (F19). serve warns and runs; restore
	// needs --yes.
	ErrLockUnsupported = errors.New("backup: file locks are not supported on the data folder")
)

// FileLock is the held lock on <data>/npme.lock.
type FileLock struct{ f *os.File }

// Lock takes an exclusive flock on <data>/npme.lock (0600) without waiting. A held lock gives ErrLocked, a file
// system without flock ErrLockUnsupported (with a nil lock).
func Lock(dataDir string) (*FileLock, error) {
	path := filepath.Join(dataDir, "npme.lock")
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if errors.Is(err, fs.ErrPermission) {
		return nil, fmt.Errorf("open %s: %w: the file belongs to another user; run with --user <owner of /data>", path, err)
	}
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if err == nil {
		return &FileLock{f: f}, nil
	}
	_ = f.Close()
	switch {
	case errors.Is(err, syscall.EWOULDBLOCK):
		return nil, ErrLocked
	case errors.Is(err, syscall.ENOTSUP), errors.Is(err, syscall.EOPNOTSUPP), errors.Is(err, syscall.ENOSYS),
		errors.Is(err, syscall.ENOLCK), errors.Is(err, syscall.EINVAL):
		return nil, fmt.Errorf("%w: %v", ErrLockUnsupported, err)
	}
	return nil, fmt.Errorf("lock %s: %w", path, err)
}

// Release drops the lock. A nil lock is fine.
func (l *FileLock) Release() error {
	if l == nil || l.f == nil {
		return nil
	}
	err := l.f.Close() // closing the only descriptor releases the flock
	l.f = nil
	return err
}
