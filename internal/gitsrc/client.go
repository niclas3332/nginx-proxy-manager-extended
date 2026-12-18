package gitsrc

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/go-git/go-billy/v5/osfs"
	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/config"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/cache"
	"github.com/go-git/go-git/v5/plumbing/transport"
	"github.com/go-git/go-git/v5/plumbing/transport/client"
	githttp "github.com/go-git/go-git/v5/plumbing/transport/http"
	gitssh "github.com/go-git/go-git/v5/plumbing/transport/ssh"
	"github.com/go-git/go-git/v5/storage/filesystem"
	"github.com/go-git/go-git/v5/storage/memory"
	"golang.org/x/crypto/ssh"
	"golang.org/x/net/proxy"
)

// Errors of ListHeads and Snapshot. A *HostKeyError is returned as is; ErrUnreachable wraps its cause.
var (
	ErrAuth           = errors.New("git: authentication failed")
	ErrRepoNotFound   = errors.New("git: repository not found")
	ErrBranchNotFound = errors.New("git: branch not found")
	ErrTooLarge       = errors.New("git: repository is too large")
	ErrUnreachable    = errors.New("git: remote is unreachable")
)

// Auth is the credential of a remote. Kind "none", "ssh_key" (Seed = ed25519 seed, HostKey = trusted
// known_hosts line or "") or "token" (TokenUser/Token as HTTP basic auth).
type Auth struct {
	Kind             string
	Seed             []byte
	TokenUser, Token string
	HostKey          string
}

// Remote is a repository with its credential. Submodules and LFS are the fetch options of Snapshot (P18): Submodules
// resolves the gitlinks listed in .gitmodules, LFS replaces Git LFS pointer files by their objects.
type Remote struct {
	URL             RepoURL
	Auth            Auth
	Submodules, LFS bool
}

// Client talks to remotes with go-git. TmpDir holds the bare clones (one new directory per Snapshot).
// Now is kept for callers (nil = time.Now); the client itself uses commit times only.
type Client struct {
	TmpDir string
	Now    func() time.Time
}

const (
	// MaxRefsBytes caps the ref advertisement (ls-remote and the start of a clone): a server that sends more fails
	// with ErrTooLarge instead of filling memory. MaxHeads caps the branches ListHeads returns.
	MaxRefsBytes   = 32 << 20
	MaxHeads       = 50000
	sshDialTimeout = 10 * time.Second
	// largeObject: blobs above this size are streamed from the pack instead of being read into memory.
	largeObject = 1 << 20
	dialScheme  = "npme-ssh"
)

// sshHandshakeTimeout bounds dial + SSH handshake + session start (a variable for the test).
var sshHandshakeTimeout = 30 * time.Second

var (
	sshOnce  sync.Once
	sshDials sync.Map // dial id → *sshDial
)

// installSSH replaces go-git's ssh transport once: ~/.ssh/config is ignored, scp-like paths stay
// home-relative and every connection goes through sshDial (see sshTransport).
func installSSH() {
	sshOnce.Do(func() {
		gitssh.DefaultSSHConfig = nil
		client.InstallProtocol("ssh", sshTransport{gitssh.NewClient(nil)})
		proxy.RegisterDialerType(dialScheme, func(u *url.URL, _ proxy.Dialer) (proxy.Dialer, error) {
			if d, ok := sshDials.Load(u.Host); ok {
				return d.(*sshDial), nil
			}
			return nil, errors.New("git: ssh dial state missing")
		})
	})
}

// sshDial is the per-call SSH dialer. go-git's own dial has no context and bounds only the TCP connect
// (the SSH handshake could hang forever) and reads ALL_PROXY. sshDial dials directly with the call's
// context, gives the connection a deadline for the handshake (cleared once the session is open) and
// closes it when the context ends.
type sshDial struct {
	ctx   context.Context
	id    string
	lim   *callLimit // the bytes the server may send (nil = no cap)
	mu    sync.Mutex
	conns []net.Conn
	stops []func() bool
}

func newSSHDial(ctx context.Context) *sshDial {
	d := &sshDial{ctx: ctx, id: hex.EncodeToString(randBytes(16))}
	d.lim, _ = ctx.Value(limitKey{}).(*callLimit)
	sshDials.Store(d.id, d)
	return d
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

func (d *sshDial) Dial(network, addr string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, addr)
}

// DialContext ignores go-git's context (Background + dial timeout) and uses the call's context.
func (d *sshDial) DialContext(_ context.Context, network, addr string) (net.Conn, error) {
	c, err := (&net.Dialer{Timeout: sshDialTimeout}).DialContext(d.ctx, network, addr)
	if err != nil {
		return nil, err
	}
	c.SetDeadline(time.Now().Add(sshHandshakeTimeout))
	if d.lim != nil {
		// One connection carries the ref advertisement and the pack.
		c = &limitConn{Conn: c, left: d.lim.refs + d.lim.pack, tooBig: d.lim.tooBig}
	}
	stop := context.AfterFunc(d.ctx, func() { c.Close() })
	d.mu.Lock()
	d.conns = append(d.conns, c)
	d.stops = append(d.stops, stop)
	d.mu.Unlock()
	return c, nil
}

// opened clears the handshake deadline: the session is open, the call's context bounds the rest.
func (d *sshDial) opened() {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, c := range d.conns {
		c.SetDeadline(time.Time{})
	}
}

// done ends the call: no more context watching, connections closed (go-git has closed them already).
func (d *sshDial) done() {
	sshDials.Delete(d.id)
	d.mu.Lock()
	defer d.mu.Unlock()
	for i, c := range d.conns {
		d.stops[i]()
		c.Close()
	}
}

// callLimit is what one git call may receive (Ruling A-I2): refs bytes of ref advertisement and pack bytes of
// pack. tooBig ends the call with ErrTooLarge as its cause. It travels in the call's context (limitKey).
type callLimit struct {
	refs, pack int64
	tooBig     func()
}

type limitKey struct{}

// withLimit returns ctx with the limits of one call that a cause ErrTooLarge ends, and its cancel function.
func withLimit(ctx context.Context, pack int64) (context.Context, context.CancelCauseFunc) {
	cctx, cancel := context.WithCancelCause(ctx)
	lim := &callLimit{refs: MaxRefsBytes, pack: pack, tooBig: func() { cancel(ErrTooLarge) }}
	return context.WithValue(cctx, limitKey{}, lim), cancel
}

// limitedReader returns an error wrapping ErrTooLarge once more than left bytes were read, and calls
// tooBig.
type limitedReader struct {
	r      io.Reader
	left   int64
	tooBig func()
}

func (l *limitedReader) Read(p []byte) (int, error) {
	if l.left < 0 {
		return 0, fmt.Errorf("%w: the server sent more than the limit", ErrTooLarge)
	}
	if int64(len(p)) > l.left+1 {
		p = p[:l.left+1]
	}
	n, err := l.r.Read(p)
	if l.left -= int64(n); l.left < 0 {
		if l.tooBig != nil {
			l.tooBig()
		}
		return n, fmt.Errorf("%w: the server sent more than the limit", ErrTooLarge)
	}
	return n, err
}

// limitConn is an SSH connection that ends the call when the server sends more than its limit.
type limitConn struct {
	net.Conn
	mu     sync.Mutex
	left   int64
	tooBig func()
}

func (c *limitConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.mu.Lock()
	c.left -= int64(n)
	over := c.left < 0
	c.mu.Unlock()
	if over {
		if c.tooBig != nil {
			c.tooBig()
		}
		c.Conn.Close()
		return n, fmt.Errorf("%w: the server sent more than the limit", ErrTooLarge)
	}
	return n, err
}

// limitTransport caps the response bodies of git's HTTP requests by the call's limitKey: the ref advertisement
// (info/refs) at MaxRefsBytes, the upload-pack answer (the pack) at the pack limit plus MaxRefsBytes.
type limitTransport struct{ inner http.RoundTripper }

func (t limitTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	res, err := t.inner.RoundTrip(req)
	if err != nil || res.Body == nil {
		return res, err
	}
	lim, _ := req.Context().Value(limitKey{}).(*callLimit)
	max := int64(MaxRefsBytes)
	var tooBig func()
	if lim != nil {
		max, tooBig = lim.refs, lim.tooBig
		if !strings.HasSuffix(req.URL.Path, "/info/refs") && lim.pack > 0 {
			max = lim.refs + lim.pack
		}
	} else if !strings.HasSuffix(req.URL.Path, "/info/refs") {
		return res, nil
	}
	res.Body = struct {
		io.Reader
		io.Closer
	}{&limitedReader{r: res.Body, left: max, tooBig: tooBig}, res.Body}
	return res, nil
}

// NewHTTPClient returns the HTTP client for git remotes: dial 10 s, TLS 10 s, response headers 30 s,
// proxy from the environment, redirects only to the same scheme, at most 3.
func NewHTTPClient() *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = http.ProxyFromEnvironment
	tr.DialContext = (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	tr.TLSHandshakeTimeout = 10 * time.Second
	tr.ResponseHeaderTimeout = 30 * time.Second
	return &http.Client{Transport: tr}
}

// InstallTransports registers hc for "https" and "http" in go-git (once, at start; not safe while git
// operations run). nil = NewHTTPClient(). The redirect rule (same scheme as the previous request, at
// most 3) and the response size caps (limitTransport) are set on a copy of hc.
func InstallTransports(hc *http.Client) {
	if hc == nil {
		hc = NewHTTPClient()
	}
	c := *hc
	inner := c.Transport
	if inner == nil {
		inner = http.DefaultTransport
	}
	c.Transport = limitTransport{inner: inner}
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 3 {
			return errors.New("git: too many redirects")
		}
		if req.URL.Scheme != via[len(via)-1].URL.Scheme {
			return errors.New("git: redirect to another scheme")
		}
		return nil
	}
	lfsHTTP = lfsClientFrom(hc)
	t := githttp.NewClient(&c)
	client.InstallProtocol("https", t)
	client.InstallProtocol("http", t)
	installSSH()
}

// sshTransport wraps go-git's ssh transport: an scp-like URL without a leading slash (git@host:path)
// sends the path without "/", so plain OpenSSH hosts resolve it relative to the user's home like git
// does; IPv6 hosts lose the brackets go-git adds. It never pushes.
type sshTransport struct{ inner transport.Transport }

func (t sshTransport) NewUploadPackSession(ep *transport.Endpoint, auth transport.AuthMethod) (transport.UploadPackSession, error) {
	e := *ep
	e.Host = strings.TrimSuffix(strings.TrimPrefix(e.Host, "["), "]")
	a, ok := auth.(*sshAuth)
	if !ok {
		return nil, transport.ErrInvalidAuthMethod
	}
	if a.relative {
		e.Path = strings.TrimPrefix(e.Path, "/")
	}
	e.Proxy = transport.ProxyOptions{URL: dialScheme + "://" + a.dial.id}
	s, err := t.inner.NewUploadPackSession(&e, auth)
	if err == nil {
		a.dial.opened()
	}
	return s, err
}

func (t sshTransport) NewReceivePackSession(*transport.Endpoint, transport.AuthMethod) (transport.ReceivePackSession, error) {
	return nil, errors.New("git: push is not supported")
}

// sshAuth is go-git's public key auth plus the home-relative flag and the per-call dialer.
type sshAuth struct {
	*gitssh.PublicKeys
	relative bool
	dial     *sshDial
}

// hostKeyAlgorithms limits the negotiation to the key types npme can verify for host: the pinned keys,
// else the trusted line. nil (unknown host) = defaults, so the presented key can be shown for trust.
func hostKeyAlgorithms(host, trusted string) []string {
	var keys []ssh.PublicKey
	if ks, ok := pinned[strings.ToLower(host)]; ok {
		keys = ks
	} else if strings.TrimSpace(trusted) != "" {
		if _, _, k, _, _, err := ssh.ParseKnownHosts([]byte(trusted)); err == nil {
			keys = []ssh.PublicKey{k}
		}
	}
	var out []string
	for _, k := range keys {
		switch k.Type() {
		case ssh.KeyAlgoRSA:
			out = append(out, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256)
		default:
			out = append(out, k.Type())
		}
	}
	return out
}

// endpoint returns the URL string and the go-git auth for r; done must be called after the git call.
func endpoint(ctx context.Context, r Remote) (raw string, auth transport.AuthMethod, done func(), err error) {
	raw, auth, d, err := endpointAuth(ctx, r)
	if d == nil {
		return raw, auth, func() {}, err
	}
	return raw, auth, d.done, err
}

func endpointAuth(ctx context.Context, r Remote) (string, transport.AuthMethod, *sshDial, error) {
	u := r.URL
	switch u.Scheme {
	case "file":
		return u.String(), nil, nil, nil
	case "https", "http":
		switch r.Auth.Kind {
		case "", "none":
			return u.String(), nil, nil, nil
		case "token":
			if u.Scheme != "https" {
				return "", nil, nil, fmt.Errorf("%w: a token is only sent over https", ErrAuth)
			}
			return u.String(), &githttp.BasicAuth{Username: r.Auth.TokenUser, Password: r.Auth.Token}, nil, nil
		}
	case "ssh":
		if r.Auth.Kind != "ssh_key" {
			return "", nil, nil, fmt.Errorf("%w: an SSH URL needs a deploy key", ErrAuth)
		}
		signer, err := Signer(r.Auth.Seed)
		if err != nil {
			return "", nil, nil, fmt.Errorf("%w: %v", ErrAuth, err)
		}
		a := &sshAuth{
			PublicKeys: &gitssh.PublicKeys{User: u.User, Signer: signer, HostKeyCallbackHelper: gitssh.HostKeyCallbackHelper{
				HostKeyCallback:   HostKeyCallback(u.Host, u.Port, r.Auth.HostKey, nil),
				HostKeyAlgorithms: hostKeyAlgorithms(u.Host, r.Auth.HostKey),
			}},
			relative: u.Relative,
			dial:     newSSHDial(ctx),
		}
		// Always the ssh:// form: sshTransport strips the slash of home-relative paths.
		su := u
		su.Relative = false
		return su.String(), a, a.dial, nil
	default:
		return "", nil, nil, fmt.Errorf("git: unsupported URL scheme %q", u.Scheme)
	}
	return "", nil, nil, fmt.Errorf("%w: unsupported auth kind %q", ErrAuth, r.Auth.Kind)
}

// mapErr maps go-git errors to the package errors. Auth and not-found errors drop the remote's text.
func mapErr(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	var he *HostKeyError
	switch {
	case errors.As(err, &he):
		return he
	case errors.Is(err, ErrAuth), errors.Is(err, ErrTooLarge):
		return err
	case ctx.Err() != nil:
		if c := context.Cause(ctx); errors.Is(c, ErrTooLarge) {
			return ErrTooLarge
		}
		return ctx.Err()
	case errors.Is(err, transport.ErrAuthenticationRequired), errors.Is(err, transport.ErrAuthorizationFailed),
		errors.Is(err, transport.ErrInvalidAuthMethod), strings.Contains(err.Error(), "unable to authenticate"):
		return ErrAuth
	case errors.Is(err, transport.ErrRepositoryNotFound):
		return ErrRepoNotFound
	case errors.Is(err, plumbing.ErrReferenceNotFound), errors.Is(err, git.NoMatchingRefSpecError{}),
		errors.Is(err, transport.ErrEmptyRemoteRepository):
		return ErrBranchNotFound
	}
	var (
		ne  net.Error
		cve *tls.CertificateVerificationError
		rhe tls.RecordHeaderError
		uae x509.UnknownAuthorityError
		hne x509.HostnameError
	)
	if errors.As(err, &ne) || errors.As(err, &cve) || errors.As(err, &rhe) || errors.As(err, &uae) || errors.As(err, &hne) {
		return fmt.Errorf("%w: %w", ErrUnreachable, err)
	}
	return fmt.Errorf("git: %w", err)
}

// ListHeads returns the branches of the remote: branch name (without refs/heads/) → commit SHA.
// An empty repository has no branches. A ref advertisement above MaxRefsBytes or more than MaxHeads branches
// fail with ErrTooLarge.
func (c *Client) ListHeads(ctx context.Context, r Remote) (map[string]string, error) {
	installSSH()
	cctx, cancel := withLimit(ctx, 0)
	defer cancel(nil)
	raw, auth, done, err := endpoint(cctx, r)
	if err != nil {
		return nil, err
	}
	defer done()
	rem := git.NewRemote(memory.NewStorage(), &config.RemoteConfig{Name: "origin", URLs: []string{raw}})
	refs, err := rem.ListContext(cctx, &git.ListOptions{Auth: auth})
	if cctx.Err() != nil { // the deadline also holds while go-git parses what it read
		return nil, mapErr(cctx, cctx.Err())
	}
	if errors.Is(err, transport.ErrEmptyRemoteRepository) {
		return map[string]string{}, nil
	}
	if err != nil {
		return nil, mapErr(cctx, err)
	}
	heads := map[string]string{}
	for _, ref := range refs {
		if ref.Type() == plumbing.HashReference && ref.Name().IsBranch() {
			if len(heads) >= MaxHeads {
				return nil, fmt.Errorf("%w: more than %d branches", ErrTooLarge, MaxHeads)
			}
			heads[ref.Name().Short()] = ref.Hash().String()
		}
	}
	return heads, nil
}

// CommitInfo describes the exported commit. Subject = first line of the message (≤ 200 characters),
// Author = name only, Time = commit time.
type CommitInfo struct {
	SHA, Subject, Author string
	Time                 time.Time
}

// Snapshot is the head commit of a branch with its tree. FS is read-only; Close removes the clone.
// Limits bound Export and the files FS opens (DefaultExportLimits; the caller may lower them). Notes are lines for
// the build log about the fetched submodules and Git LFS objects.
type Snapshot struct {
	Commit CommitInfo
	FS     fs.FS
	Limits ExportLimits
	Notes  []string
	dir    string
	close  func() error
}

// Close removes the clone.
func (s *Snapshot) Close() error {
	var err error
	if s.close != nil {
		err = s.close()
	}
	if s.dir != "" {
		if rerr := os.RemoveAll(s.dir); err == nil {
			err = rerr
		}
	}
	return err
}

// Snapshot clones branch with depth 1 into a new bare repo under TmpDir and returns its head commit.
// maxBytes > 0 caps the clone directory (watchdog every second, checked again at the end) → ErrTooLarge;
// one object above min(maxBytes, MaxObjectBytes) inflated → ErrTooLarge while the pack streams in.
// With r.Submodules the submodules are fetched into the same directory (submodule.go), with r.LFS the Git LFS objects
// (lfs.go); both count against maxBytes. Notes describes what was fetched besides the commit.
func (c *Client) Snapshot(ctx context.Context, r Remote, branch string, maxBytes int64) (_ *Snapshot, err error) {
	installSSH()
	pack := maxBytes
	if pack <= 0 {
		pack = 16 << 30 // repo_max_mb's maximum
	}
	cctx, cancel := withLimit(ctx, pack)
	defer cancel(nil)
	dir, err := os.MkdirTemp(c.TmpDir, "clone-*.git")
	if err != nil {
		return nil, fmt.Errorf("git: create clone directory: %w", err)
	}
	f := &fetcher{ctx: cctx, cancel: cancel, dir: dir, max: maxBytes, seen: map[string]*treeFS{}, mountOf: map[*treeFS]mountInfo{}}
	defer func() {
		if err != nil {
			f.closeAll()
			os.RemoveAll(dir)
		}
	}()

	if maxBytes > 0 {
		go watchSize(cctx, cancel, dir, maxBytes)
	}
	repo, err := f.clone(r, dir, plumbing.NewBranchReferenceName(branch))
	if err != nil {
		return nil, mapErr(cctx, err)
	}
	head, err := repo.Head()
	if err != nil {
		return nil, mapErr(cctx, err)
	}
	commit, err := repo.CommitObject(head.Hash())
	if err != nil {
		return nil, fmt.Errorf("git: read commit: %w", err)
	}
	tree, err := commit.Tree()
	if err != nil {
		return nil, fmt.Errorf("git: read tree: %w", err)
	}
	when := commit.Committer.When
	snap := &Snapshot{
		Commit: CommitInfo{SHA: commit.Hash.String(), Subject: subject(commit.Message), Author: commit.Author.Name, Time: when},
		Limits: DefaultExportLimits,
		dir:    dir,
		close:  f.closeAll,
	}
	root := &treeFS{root: tree, store: repo.Storer, mtime: when, lim: &snap.Limits}
	f.mtime, f.lim = when, &snap.Limits
	if r.Submodules {
		if err := f.submodules(root, r, "", 1); err != nil {
			return nil, err
		}
	}
	if r.LFS {
		if err := f.lfs(root, r); err != nil {
			return nil, err
		}
	}
	if maxBytes > 0 && dirSize(dir) > maxBytes {
		return nil, ErrTooLarge
	}
	if cctx.Err() != nil {
		return nil, mapErr(cctx, cctx.Err())
	}
	snap.FS, snap.Notes = root, f.notes
	return snap, nil
}

// fetcher is the state of one Snapshot: the clone directory (submodules and LFS objects live below it, so the
// size watchdog sees them), its byte cap, the opened storages and the notes for the build log.
type fetcher struct {
	ctx    context.Context
	cancel context.CancelCauseFunc
	dir    string
	max    int64
	mtime  time.Time
	lim    *ExportLimits

	mu      sync.Mutex
	closers []func() error
	notes   []string
	modules int                // submodules fetched
	seen    map[string]*treeFS // "<url> <sha>" → fetched submodule tree
	mountOf map[*treeFS]mountInfo
}

// mountInfo is the remote a submodule tree was fetched from.
type mountInfo struct{ r Remote }

func (f *fetcher) note(format string, args ...any) {
	f.notes = append(f.notes, fmt.Sprintf(format, args...))
}

func (f *fetcher) closeAll() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	var first error
	for _, c := range f.closers {
		if err := c(); err != nil && first == nil {
			first = err
		}
	}
	f.closers = nil
	return first
}

// storage opens the bare repository in dir with the per-object cap of the clone.
func (f *fetcher) storage(dir string) *limitStorage {
	st := filesystem.NewStorageWithOptions(osfs.New(dir, osfs.WithBoundOS()), cache.NewObjectLRUDefault(),
		filesystem.Options{LargeObjectThreshold: largeObject})
	f.mu.Lock()
	f.closers = append(f.closers, st.Close)
	f.mu.Unlock()
	maxObj := int64(MaxObjectBytes)
	if f.max > 0 {
		maxObj = min(maxObj, f.max)
	}
	return &limitStorage{Storage: st, max: maxObj, tooBig: func() { f.cancel(ErrTooLarge) }}
}

// clone clones ref ("" = the remote's HEAD) of r with depth 1 into the new bare repository dir. The error is go-git's
// (callers map it).
func (f *fetcher) clone(r Remote, dir string, ref plumbing.ReferenceName) (*git.Repository, error) {
	raw, auth, done, err := endpoint(f.ctx, r)
	if err != nil {
		return nil, err
	}
	defer done()
	return git.CloneContext(f.ctx, f.storage(dir), nil, &git.CloneOptions{
		URL:           raw,
		Auth:          auth,
		ReferenceName: ref,
		SingleBranch:  true,
		Depth:         1,
		Tags:          git.NoTags,
	})
}

// fetchCommit fetches commit sha of r with depth 1 into the new bare repository dir ("want <sha>"); a server that
// does not allow it answers git.ErrExactSHA1NotSupported or an upload-pack error.
func (f *fetcher) fetchCommit(r Remote, dir, sha string) (*git.Repository, error) {
	raw, auth, done, err := endpoint(f.ctx, r)
	if err != nil {
		return nil, err
	}
	defer done()
	repo, err := git.Init(f.storage(dir), nil)
	if err != nil {
		return nil, err
	}
	rem, err := repo.CreateRemote(&config.RemoteConfig{Name: "origin", URLs: []string{raw}})
	if err != nil {
		return nil, err
	}
	err = rem.FetchContext(f.ctx, &git.FetchOptions{
		RefSpecs: []config.RefSpec{config.RefSpec(sha + ":refs/heads/npme-submodule")},
		Auth:     auth,
		Depth:    1,
		Tags:     git.NoTags,
	})
	if err != nil {
		return nil, err
	}
	return repo, nil
}

func subject(msg string) string {
	line, _, _ := strings.Cut(msg, "\n")
	line = strings.TrimSpace(line)
	if utf8.RuneCountInString(line) > 200 {
		line = string([]rune(line)[:200])
	}
	return line
}

func watchSize(ctx context.Context, cancel context.CancelCauseFunc, dir string, max int64) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if dirSize(dir) > max {
				cancel(ErrTooLarge)
				return
			}
		}
	}
}

func dirSize(dir string) int64 {
	var n int64
	filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			if fi, err := d.Info(); err == nil {
				n += fi.Size()
			}
		}
		return nil
	})
	return n
}
