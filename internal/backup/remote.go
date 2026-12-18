package backup

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// Errors of the remote target (P18).
var (
	// ErrRemoteOff: no remote target is set.
	ErrRemoteOff = errors.New("backup: no remote target is set")
	// ErrRemote wraps every failure of the remote target (connection, login, transfer); the text is safe to show.
	ErrRemote = errors.New("backup: the remote target failed")
	// ErrHostKey: the SFTP server presented another host key than the pinned one (or none is pinned).
	ErrHostKey = errors.New("backup: the SFTP host key is not the trusted one")
)

// HostKeyError is ErrHostKey with the fingerprint the server presented (shown to the admin to confirm).
type HostKeyError struct{ Presented string }

func (e *HostKeyError) Error() string {
	return ErrHostKey.Error() + ": the server presented " + e.Presented
}
func (e *HostKeyError) Unwrap() error { return ErrHostKey }

// remoteTimeout bounds connecting and every short request; transfers are bounded by their context only.
const remoteTimeout = 30 * time.Second

// RemoteFile is one backup file on the remote target.
type RemoteFile struct {
	Name      string    `json:"name"`
	SizeBytes int64     `json:"size_bytes"`
	ModTime   time.Time `json:"mod_time"`
}

// Remote is an open connection to the remote target. Names are backup file names (nameRe) or their sidecars.
type Remote interface {
	Put(ctx context.Context, name string, r io.Reader, size int64) error
	Get(ctx context.Context, name string, w io.Writer) error
	// List returns the backup files (sidecars are not listed), newest name first.
	List(ctx context.Context) ([]RemoteFile, error)
	Delete(ctx context.Context, name string) error
	Close() error
}

// remoteErr wraps err as ErrRemote with a short text (no secrets: neither library puts them into errors).
func remoteErr(what string, err error) error {
	if err == nil {
		return nil
	}
	var hk *HostKeyError
	if errors.As(err, &hk) || errors.Is(err, context.Canceled) {
		return err
	}
	return fmt.Errorf("%w: %s: %s", ErrRemote, what, shortError(err))
}

// OpenRemote connects to the remote target of r with its secrets.
func OpenRemote(ctx context.Context, r RemoteSettings, sec RemoteSecrets) (Remote, error) {
	switch r.Type {
	case RemoteS3:
		return openS3(ctx, r, sec)
	case RemoteSFTP:
		return openSFTP(ctx, r, sec)
	}
	return nil, ErrRemoteOff
}

// ---- S3 ----

type s3Remote struct {
	c      *minio.Client
	bucket string
	prefix string
}

func openS3(ctx context.Context, r RemoteSettings, sec RemoteSecrets) (Remote, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = http.ProxyFromEnvironment
	tr.ResponseHeaderTimeout = remoteTimeout
	o := &minio.Options{
		Creds: credentials.NewStaticV4(r.AccessKeyID, sec.SecretKey, ""), Secure: !r.Insecure, Region: r.Region,
		Transport: tr, MaxRetries: 3,
	}
	if r.PathStyle {
		o.BucketLookup = minio.BucketLookupPath
	}
	c, err := minio.New(r.Endpoint, o)
	if err != nil {
		return nil, remoteErr("connect", err)
	}
	prefix := strings.Trim(r.Prefix, "/")
	if prefix != "" {
		prefix += "/"
	}
	s := &s3Remote{c: c, bucket: r.Bucket, prefix: prefix}
	cctx, cancel := context.WithTimeout(ctx, remoteTimeout)
	defer cancel()
	ok, err := c.BucketExists(cctx, r.Bucket)
	if err != nil {
		return nil, remoteErr("open the bucket", err)
	}
	if !ok {
		return nil, fmt.Errorf("%w: the bucket %q does not exist", ErrRemote, r.Bucket)
	}
	return s, nil
}

func (s *s3Remote) Put(ctx context.Context, name string, r io.Reader, size int64) error {
	_, err := s.c.PutObject(ctx, s.bucket, s.prefix+name, r, size, minio.PutObjectOptions{ContentType: "application/octet-stream"})
	return remoteErr("upload "+name, err)
}

func (s *s3Remote) Get(ctx context.Context, name string, w io.Writer) error {
	obj, err := s.c.GetObject(ctx, s.bucket, s.prefix+name, minio.GetObjectOptions{})
	if err != nil {
		return remoteErr("download "+name, err)
	}
	defer obj.Close()
	if _, err := io.Copy(w, obj); err != nil {
		var er minio.ErrorResponse
		if errors.As(err, &er) && er.Code == "NoSuchKey" {
			return ErrNotFound
		}
		return remoteErr("download "+name, err)
	}
	return nil
}

func (s *s3Remote) List(ctx context.Context) ([]RemoteFile, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var out []RemoteFile
	var lerr error
	for o := range s.c.ListObjects(ctx, s.bucket, minio.ListObjectsOptions{Prefix: s.prefix}) {
		if o.Err != nil {
			if lerr == nil {
				lerr = o.Err
			}
			continue
		}
		name := strings.TrimPrefix(o.Key, s.prefix)
		if nameRe.MatchString(name) {
			out = append(out, RemoteFile{Name: name, SizeBytes: o.Size, ModTime: o.LastModified})
		}
	}
	if lerr != nil {
		return nil, remoteErr("list", lerr)
	}
	sortRemote(out)
	return out, nil
}

func (s *s3Remote) Delete(ctx context.Context, name string) error {
	return remoteErr("delete "+name, s.c.RemoveObject(ctx, s.bucket, s.prefix+name, minio.RemoveObjectOptions{}))
}

func (s *s3Remote) Close() error { return nil }

// ---- SFTP ----

type sftpRemote struct {
	conn *ssh.Client
	c    *sftp.Client
	dir  string
}

// hostKeyCheck accepts only the pinned fingerprint; any other key (or none pinned) is a *HostKeyError with the
// presented fingerprint.
func hostKeyCheck(pinned string) ssh.HostKeyCallback {
	return func(_ string, _ net.Addr, key ssh.PublicKey) error {
		got := ssh.FingerprintSHA256(key)
		if pinned == "" || got != pinned {
			return &HostKeyError{Presented: got}
		}
		return nil
	}
}

func openSFTP(ctx context.Context, r RemoteSettings, sec RemoteSecrets) (Remote, error) {
	var auth []ssh.AuthMethod
	if sec.PrivateKey != "" {
		signer, err := ssh.ParsePrivateKey([]byte(sec.PrivateKey))
		if err != nil {
			return nil, fmt.Errorf("%w: the private key cannot be read (an unencrypted OpenSSH or PEM key is needed)", ErrRemote)
		}
		auth = append(auth, ssh.PublicKeys(signer))
	}
	if sec.Password != "" {
		auth = append(auth, ssh.Password(sec.Password))
	}
	if len(auth) == 0 {
		return nil, fmt.Errorf("%w: set a password or a private key", ErrRemote)
	}
	port := r.Port
	if port == 0 {
		port = 22
	}
	addr := net.JoinHostPort(strings.Trim(r.Host, "[]"), strconv.Itoa(port))
	cctx, cancel := context.WithTimeout(ctx, remoteTimeout)
	defer cancel()
	nc, err := (&net.Dialer{}).DialContext(cctx, "tcp", addr)
	if err != nil {
		return nil, remoteErr("connect", err)
	}
	stop := context.AfterFunc(cctx, func() { _ = nc.Close() }) // the SSH handshake ends with the deadline
	cc, chans, reqs, err := ssh.NewClientConn(nc, addr, &ssh.ClientConfig{
		User: r.User, Auth: auth, HostKeyCallback: hostKeyCheck(r.HostKey), Timeout: remoteTimeout,
	})
	stop()
	if err != nil {
		_ = nc.Close()
		var hk *HostKeyError
		if errors.As(err, &hk) {
			return nil, hk
		}
		return nil, remoteErr("log in", err)
	}
	conn := ssh.NewClient(cc, chans, reqs)
	c, err := sftp.NewClient(conn)
	if err != nil {
		_ = conn.Close()
		return nil, remoteErr("start SFTP", err)
	}
	s := &sftpRemote{conn: conn, c: c, dir: r.Path}
	if err := c.MkdirAll(r.Path); err != nil {
		_ = s.Close()
		return nil, remoteErr("create the folder", err)
	}
	return s, nil
}

func (s *sftpRemote) p(name string) string { return path.Join(s.dir, name) }

// Put writes name.part and renames it, so a cut upload never looks like a backup.
func (s *sftpRemote) Put(ctx context.Context, name string, r io.Reader, _ int64) error {
	tmp := s.p(name + ".part")
	f, err := s.c.Create(tmp)
	if err != nil {
		return remoteErr("upload "+name, err)
	}
	_, err = f.ReadFrom(ctxReader{ctx, r})
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		_ = s.c.Remove(s.p(name)) // PosixRename replaces; plain Rename does not on every server
		err = s.c.Rename(tmp, s.p(name))
	}
	if err != nil {
		_ = s.c.Remove(tmp)
		return remoteErr("upload "+name, err)
	}
	return nil
}

func (s *sftpRemote) Get(ctx context.Context, name string, w io.Writer) error {
	f, err := s.c.Open(s.p(name))
	if errors.Is(err, fs.ErrNotExist) || isSFTPNotExist(err) {
		return ErrNotFound
	}
	if err != nil {
		return remoteErr("download "+name, err)
	}
	defer f.Close()
	if _, err := f.WriteTo(ctxWriter{ctx, w}); err != nil {
		return remoteErr("download "+name, err)
	}
	return nil
}

func (s *sftpRemote) List(context.Context) ([]RemoteFile, error) {
	ents, err := s.c.ReadDir(s.dir)
	if err != nil {
		return nil, remoteErr("list", err)
	}
	var out []RemoteFile
	for _, e := range ents {
		if e.Mode().IsRegular() && nameRe.MatchString(e.Name()) {
			out = append(out, RemoteFile{Name: e.Name(), SizeBytes: e.Size(), ModTime: e.ModTime()})
		}
	}
	sortRemote(out)
	return out, nil
}

func (s *sftpRemote) Delete(_ context.Context, name string) error {
	err := s.c.Remove(s.p(name))
	if err != nil && isSFTPNotExist(err) {
		return nil
	}
	return remoteErr("delete "+name, err)
}

func (s *sftpRemote) Close() error {
	err := s.c.Close()
	if cerr := s.conn.Close(); err == nil {
		err = cerr
	}
	return err
}

func isSFTPNotExist(err error) bool {
	var se *sftp.StatusError
	return errors.As(err, &se) && se.FxCode() == sftp.ErrSSHFxNoSuchFile
}

// sortRemote sorts like Engine.List: newest name first.
func sortRemote(out []RemoteFile) {
	sort.Slice(out, func(i, j int) bool {
		ti, ni := nameOrder(out[i].Name)
		tj, nj := nameOrder(out[j].Name)
		if ti != tj {
			return ti > tj
		}
		return ni > nj
	})
}

type ctxWriter struct {
	ctx context.Context
	w   io.Writer
}

func (c ctxWriter) Write(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.w.Write(p)
}
