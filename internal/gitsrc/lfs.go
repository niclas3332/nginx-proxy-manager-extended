package gitsrc

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/filemode"
	"github.com/go-git/go-git/v5/plumbing/object"
	"golang.org/x/crypto/ssh"
)

const (
	// lfsPointerMax is the largest blob read as a possible pointer file (Git LFS writes about 130 bytes).
	lfsPointerMax = 1024
	lfsBatchSize  = 100
	lfsBatchBody  = 8 << 20
	lfsMediaType  = "application/vnd.git-lfs+json"
	maxAttributes = 64 << 10
)

var lfsVersion = "version https://git-lfs.github.com/spec/v1"

// lfsStore holds the fetched Git LFS objects of a snapshot: <clone dir>/npme-lfs/<oid>, oid → size.
type lfsStore struct {
	dir  string
	objs map[string]int64
}

// lfsObj is a fetched object that replaces a pointer file.
type lfsObj struct {
	size int64
	open func() (io.ReadCloser, error)
}

// lfsPointer is a parsed pointer file.
type lfsPointer struct {
	OID  string
	Size int64
}

// parsePointer parses a Git LFS pointer file (spec v1): the version line, then "key value" lines with oid
// sha256:<64 hex> and size; every line ends with a newline.
func parsePointer(b []byte) (lfsPointer, bool) {
	if len(b) == 0 || b[len(b)-1] != '\n' {
		return lfsPointer{}, false
	}
	lines := strings.Split(string(b[:len(b)-1]), "\n")
	if len(lines) < 3 || lines[0] != lfsVersion {
		return lfsPointer{}, false
	}
	var p lfsPointer
	sized := false
	for _, l := range lines[1:] {
		k, v, ok := strings.Cut(l, " ")
		if !ok {
			return lfsPointer{}, false
		}
		switch k {
		case "oid":
			h, ok := strings.CutPrefix(v, "sha256:")
			if !ok || len(h) != 64 || strings.ToLower(h) != h {
				return lfsPointer{}, false
			}
			if _, err := hex.DecodeString(h); err != nil {
				return lfsPointer{}, false
			}
			p.OID = h
		case "size":
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n < 0 {
				return lfsPointer{}, false
			}
			p.Size, sized = n, true
		}
	}
	return p, p.OID != "" && sized
}

// lfsObject returns the fetched object of blob b when b is a pointer file whose object is in the store. A pointer
// without a fetched object (its repository does not mark the path filter=lfs) stays a plain file.
func (t *treeFS) lfsObject(b *object.Blob) (lfsObj, bool, error) {
	if t.lfs == nil || b.Size > lfsPointerMax || b.Size < int64(len(lfsVersion)) {
		return lfsObj{}, false, nil
	}
	r, err := b.Reader()
	if err != nil {
		return lfsObj{}, false, err
	}
	data, err := io.ReadAll(io.LimitReader(r, lfsPointerMax))
	r.Close()
	if err != nil {
		return lfsObj{}, false, err
	}
	p, ok := parsePointer(data)
	if !ok {
		return lfsObj{}, false, nil
	}
	size, ok := t.lfs.objs[p.OID]
	if !ok {
		return lfsObj{}, false, nil
	}
	file := filepath.Join(t.lfs.dir, p.OID)
	return lfsObj{size: size, open: func() (io.ReadCloser, error) { return os.Open(file) }}, true, nil
}

// lfsRepo is one repository of a snapshot (the root or a submodule) with its remote and path.
type lfsRepo struct {
	t      *treeFS
	r      Remote
	prefix string
}

// lfs fetches the Git LFS objects of the snapshot and its submodules (Ruling P18-2). A repository is scanned only when
// one of its .gitattributes files has filter=lfs; then every blob of at most 1 KiB is checked for the pointer
// format. Objects are fetched over the batch API (https; SSH remotes authenticate with git-lfs-authenticate),
// verified by SHA-256 and size and counted against the snapshot's byte cap.
func (f *fetcher) lfs(root *treeFS, r Remote) error {
	repos := []lfsRepo{{t: root, r: r}}
	for i := 0; i < len(repos); i++ {
		for p, m := range repos[i].t.mounts {
			if mi, ok := f.mountOf[m]; ok && !slices.ContainsFunc(repos, func(x lfsRepo) bool { return x.t == m }) {
				repos = append(repos, lfsRepo{t: m, r: mi.r, prefix: path.Join(repos[i].prefix, p)})
			}
		}
	}
	store := &lfsStore{dir: filepath.Join(f.dir, "npme-lfs"), objs: map[string]int64{}}
	var used int64 = -1
	fetched, bytes := 0, int64(0)
	for _, rp := range repos {
		ptrs, err := scanPointers(rp.t)
		if err != nil {
			return fmt.Errorf("git: Git LFS: %w", err)
		}
		for oid := range ptrs {
			if _, ok := store.objs[oid]; ok {
				delete(ptrs, oid)
			}
		}
		if len(ptrs) == 0 {
			continue
		}
		if used < 0 {
			if err := os.MkdirAll(store.dir, 0o700); err != nil {
				return fmt.Errorf("git: Git LFS: %w", err)
			}
			used = dirSize(f.dir)
		}
		n, sz, err := f.lfsFetch(rp, ptrs, store, &used)
		if err != nil {
			return err
		}
		fetched, bytes = fetched+n, bytes+sz
	}
	if fetched == 0 {
		return nil
	}
	for _, rp := range repos {
		rp.t.lfs = store
	}
	f.note("Git LFS: %d objects (%d MB) fetched", fetched, (bytes+(1<<20)-1)>>20)
	return nil
}

// scanPointers returns the pointer files of t (oid → pointer and the first path), or nil when no .gitattributes of
// t names filter=lfs. Sub-trees are visited once per hash; submodule gitlinks are not followed (their own scan).
func scanPointers(t *treeFS) (map[string]lfsPtr, error) {
	type cand struct {
		h    plumbing.Hash
		path string
	}
	var (
		cands   []cand
		usesLFS bool
		seen    = map[plumbing.Hash]bool{}
	)
	var walk func(tree *object.Tree, prefix string) error
	walk = func(tree *object.Tree, prefix string) error {
		for i := range tree.Entries {
			e := &tree.Entries[i]
			p := path.Join(prefix, e.Name)
			switch e.Mode {
			case filemode.Dir:
				if seen[e.Hash] {
					continue
				}
				seen[e.Hash] = true
				sub, err := object.GetTree(t.store, e.Hash)
				if err != nil {
					return err
				}
				if err := walk(sub, p); err != nil {
					return err
				}
			case filemode.Regular, filemode.Executable, filemode.Deprecated:
				if e.Name == ".gitattributes" && !usesLFS {
					b, err := object.GetBlob(t.store, e.Hash)
					if err != nil {
						return err
					}
					if b.Size <= maxAttributes {
						if data, err := blobBytes(b, maxAttributes); err == nil && bytes.Contains(data, []byte("filter=lfs")) {
							usesLFS = true
						}
					}
				}
				if !seen[e.Hash] {
					seen[e.Hash] = true
					cands = append(cands, cand{e.Hash, p})
				}
			}
		}
		return nil
	}
	if err := walk(t.root, ""); err != nil {
		return nil, err
	}
	if !usesLFS {
		return nil, nil
	}
	out := map[string]lfsPtr{}
	for _, c := range cands {
		b, err := object.GetBlob(t.store, c.h)
		if err != nil {
			return nil, err
		}
		if b.Size > lfsPointerMax || b.Size < int64(len(lfsVersion)) {
			continue
		}
		data, err := blobBytes(b, lfsPointerMax)
		if err != nil {
			return nil, err
		}
		if p, ok := parsePointer(data); ok {
			if _, dup := out[p.OID]; !dup {
				out[p.OID] = lfsPtr{size: p.Size, path: c.path}
			}
		}
	}
	return out, nil
}

type lfsPtr struct {
	size int64
	path string
}

func blobBytes(b *object.Blob, max int64) ([]byte, error) {
	r, err := b.Reader()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return io.ReadAll(io.LimitReader(r, max))
}

// lfsHTTP is the HTTP client of the LFS batch API and the object downloads (set by InstallTransports).
var lfsHTTP *http.Client

func lfsClient() *http.Client {
	if lfsHTTP != nil {
		return lfsHTTP
	}
	return lfsClientFrom(NewHTTPClient())
}

// lfsClientFrom copies hc with the LFS redirect rule: https only, at most 3.
func lfsClientFrom(hc *http.Client) *http.Client {
	c := *hc
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 3 {
			return errors.New("git: too many redirects")
		}
		if req.URL.Scheme != "https" {
			return errors.New("git: Git LFS redirect to a URL that is not https")
		}
		return nil
	}
	return &c
}

// lfsEndpoint is the batch endpoint of a remote: an https URL and the headers to send to it.
type lfsEndpoint struct {
	url    string
	header http.Header
}

func (f *fetcher) lfsEndpoint(r Remote) (lfsEndpoint, error) {
	switch r.URL.Scheme {
	case "https":
		u := url.URL{Scheme: "https", Host: r.URL.Host, Path: r.URL.Path}
		if r.URL.Port != 0 {
			u.Host = net.JoinHostPort(r.URL.Host, strconv.Itoa(r.URL.Port))
		} else if strings.Contains(u.Host, ":") {
			u.Host = "[" + u.Host + "]"
		}
		if strings.HasSuffix(u.Path, ".git") {
			u.Path += "/info/lfs"
		} else {
			u.Path = strings.TrimSuffix(u.Path, "/") + ".git/info/lfs"
		}
		h := http.Header{}
		if r.Auth.Kind == "token" {
			req := http.Request{Header: http.Header{}}
			req.SetBasicAuth(r.Auth.TokenUser, r.Auth.Token)
			h.Set("Authorization", req.Header.Get("Authorization"))
		}
		return lfsEndpoint{url: u.String(), header: h}, nil
	case "ssh":
		return sshLFSAuth(f.ctx, r)
	}
	return lfsEndpoint{}, fmt.Errorf("git: Git LFS needs an https or SSH repository URL (%s); turn off Git LFS for this source to deploy the pointer files", r.URL.String())
}

// lfsFetch fetches the objects of ptrs into store; used is the byte count of the clone folder so far.
func (f *fetcher) lfsFetch(rp lfsRepo, ptrs map[string]lfsPtr, store *lfsStore, used *int64) (int, int64, error) {
	where := cmpOrRoot(rp.prefix)
	ep, err := f.lfsEndpoint(rp.r)
	if err != nil {
		return 0, 0, fmt.Errorf("Git LFS of %s: %w", where, err)
	}
	oids := make([]string, 0, len(ptrs))
	for oid := range ptrs {
		oids = append(oids, oid)
	}
	slices.Sort(oids)
	n, total := 0, int64(0)
	for len(oids) > 0 {
		batch := oids[:min(lfsBatchSize, len(oids))]
		oids = oids[len(batch):]
		objs, err := f.lfsBatch(ep, batch, ptrs)
		if err != nil {
			return n, total, fmt.Errorf("Git LFS of %s: %w", where, err)
		}
		for _, oid := range batch {
			p := ptrs[oid]
			full := path.Join(rp.prefix, p.path)
			o, ok := objs[oid]
			switch {
			case !ok:
				return n, total, fmt.Errorf("Git LFS object of %s is missing: the server did not answer for it", full)
			case o.Error != nil && (o.Error.Code == 404 || o.Error.Code == 410):
				return n, total, fmt.Errorf("Git LFS object of %s is missing on the server", full)
			case o.Error != nil:
				return n, total, fmt.Errorf("Git LFS object of %s: the server answered %d: %s", full, o.Error.Code, cut(o.Error.Message, 200))
			case o.Actions.Download == nil:
				return n, total, fmt.Errorf("Git LFS object of %s: the server sent no download link", full)
			}
			if f.max > 0 && *used+p.size > f.max {
				return n, total, fmt.Errorf("%w: the Git LFS objects do not fit into repo_max_mb", ErrTooLarge)
			}
			if err := f.lfsDownload(*o.Actions.Download, oid, p.size, store.dir); err != nil {
				return n, total, fmt.Errorf("Git LFS object of %s: %w", full, err)
			}
			store.objs[oid] = p.size
			*used += p.size
			n, total = n+1, total+p.size
		}
	}
	return n, total, nil
}

type lfsAction struct {
	Href   string            `json:"href"`
	Header map[string]string `json:"header"`
}

type lfsBatchObject struct {
	OID     string `json:"oid"`
	Size    int64  `json:"size"`
	Actions struct {
		Download *lfsAction `json:"download"`
	} `json:"actions"`
	Error *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// lfsBatch asks the batch API for download links of oids.
func (f *fetcher) lfsBatch(ep lfsEndpoint, oids []string, ptrs map[string]lfsPtr) (map[string]lfsBatchObject, error) {
	type obj struct {
		OID  string `json:"oid"`
		Size int64  `json:"size"`
	}
	body := struct {
		Operation string   `json:"operation"`
		Transfers []string `json:"transfers"`
		Objects   []obj    `json:"objects"`
		HashAlgo  string   `json:"hash_algo"`
	}{Operation: "download", Transfers: []string{"basic"}, HashAlgo: "sha256"}
	for _, oid := range oids {
		body.Objects = append(body.Objects, obj{OID: oid, Size: ptrs[oid].size})
	}
	data, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(f.ctx, http.MethodPost, ep.url+"/objects/batch", bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	for k, v := range ep.header {
		req.Header[k] = v
	}
	req.Header.Set("Accept", lfsMediaType)
	req.Header.Set("Content-Type", lfsMediaType)
	res, err := lfsClient().Do(req)
	if err != nil {
		return nil, lfsNetErr(f.ctx, err)
	}
	defer res.Body.Close()
	switch {
	case res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden:
		return nil, fmt.Errorf("%w: the Git LFS server answered HTTP %d", ErrAuth, res.StatusCode)
	case res.StatusCode == http.StatusNotFound:
		return nil, errors.New("the server has no Git LFS endpoint for this repository (HTTP 404)")
	case res.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("the Git LFS batch request answered HTTP %d", res.StatusCode)
	}
	var out struct {
		Transfer string           `json:"transfer"`
		Objects  []lfsBatchObject `json:"objects"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, lfsBatchBody)).Decode(&out); err != nil {
		return nil, fmt.Errorf("the Git LFS batch answer is not valid JSON: %v", err)
	}
	if out.Transfer != "" && out.Transfer != "basic" {
		return nil, fmt.Errorf("the Git LFS server chose the transfer %q; only basic is supported", cut(out.Transfer, 40))
	}
	m := make(map[string]lfsBatchObject, len(out.Objects))
	for _, o := range out.Objects {
		m[o.OID] = o
	}
	return m, nil
}

// lfsDownload fetches one object into dir/<oid> and checks its size and SHA-256.
func (f *fetcher) lfsDownload(a lfsAction, oid string, size int64, dir string) error {
	u, err := url.Parse(a.Href)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return errors.New("the download link is not an https URL")
	}
	req, err := http.NewRequestWithContext(f.ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	for k, v := range a.Header {
		req.Header.Set(k, v)
	}
	res, err := lfsClient().Do(req)
	if err != nil {
		return lfsNetErr(f.ctx, err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("the download answered HTTP %d", res.StatusCode)
	}
	tmp, err := os.CreateTemp(dir, "tmp-*")
	if err != nil {
		return err
	}
	defer func() {
		tmp.Close()
		os.Remove(tmp.Name())
	}()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(res.Body, size+1))
	if err != nil {
		return lfsNetErr(f.ctx, err)
	}
	if n != size {
		return fmt.Errorf("the object has %d bytes, the pointer file says %d", n, size)
	}
	if hex.EncodeToString(h.Sum(nil)) != oid {
		return errors.New("the object does not match its SHA-256")
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(dir, oid))
}

func lfsNetErr(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		if c := context.Cause(ctx); errors.Is(c, ErrTooLarge) {
			return ErrTooLarge
		}
		return ctx.Err()
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err // the URL may carry a signed query
	}
	return fmt.Errorf("%w: %w", ErrUnreachable, err)
}

// sshLFSAuth runs git-lfs-authenticate <path> download over SSH (the source's deploy key and host key rules) and
// returns the https endpoint it names with its headers.
func sshLFSAuth(ctx context.Context, r Remote) (lfsEndpoint, error) {
	if r.Auth.Kind != "ssh_key" {
		return lfsEndpoint{}, fmt.Errorf("%w: an SSH URL needs a deploy key", ErrAuth)
	}
	p := r.URL.Path
	if r.URL.Relative {
		p = strings.TrimPrefix(p, "/")
	}
	if strings.ContainsAny(p, `'\`) {
		return lfsEndpoint{}, errors.New("git: the repository path cannot be sent to git-lfs-authenticate")
	}
	signer, err := Signer(r.Auth.Seed)
	if err != nil {
		return lfsEndpoint{}, fmt.Errorf("%w: %v", ErrAuth, err)
	}
	port := r.URL.Port
	if port == 0 {
		port = 22
	}
	addr := net.JoinHostPort(r.URL.Host, strconv.Itoa(port))
	cfg := &ssh.ClientConfig{
		User:              r.URL.User,
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback:   HostKeyCallback(r.URL.Host, r.URL.Port, r.Auth.HostKey, nil),
		HostKeyAlgorithms: hostKeyAlgorithms(r.URL.Host, r.Auth.HostKey),
		Timeout:           sshHandshakeTimeout,
	}
	conn, err := (&net.Dialer{Timeout: sshDialTimeout}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return lfsEndpoint{}, mapErr(ctx, err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(sshHandshakeTimeout))
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	c, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		if strings.Contains(err.Error(), "unable to authenticate") {
			return lfsEndpoint{}, ErrAuth
		}
		return lfsEndpoint{}, mapErr(ctx, err)
	}
	client := ssh.NewClient(c, chans, reqs)
	defer client.Close()
	sess, err := client.NewSession()
	if err != nil {
		return lfsEndpoint{}, mapErr(ctx, err)
	}
	defer sess.Close()
	out, err := sess.StdoutPipe()
	if err != nil {
		return lfsEndpoint{}, err
	}
	if err := sess.Start("git-lfs-authenticate '" + p + "' download"); err != nil {
		return lfsEndpoint{}, mapErr(ctx, err)
	}
	data, rerr := io.ReadAll(io.LimitReader(out, 64<<10))
	werr := sess.Wait()
	if rerr != nil || werr != nil {
		return lfsEndpoint{}, errors.New("git: the SSH server did not run git-lfs-authenticate (Git LFS over SSH needs it); use an https URL with a token")
	}
	var auth struct {
		Href   string            `json:"href"`
		Header map[string]string `json:"header"`
	}
	if err := json.Unmarshal(data, &auth); err != nil {
		return lfsEndpoint{}, errors.New("git: git-lfs-authenticate answered no valid JSON")
	}
	u, err := url.Parse(auth.Href)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return lfsEndpoint{}, errors.New("git: git-lfs-authenticate named an endpoint that is not https")
	}
	h := http.Header{}
	for k, v := range auth.Header {
		h.Set(k, v)
	}
	return lfsEndpoint{url: strings.TrimSuffix(auth.Href, "/"), header: h}, nil
}

// cut returns s cut to at most max bytes.
func cut(s string, max int) string {
	if len(s) > max {
		return s[:max]
	}
	return s
}
