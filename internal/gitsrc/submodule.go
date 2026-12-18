package gitsrc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/go-git/go-git/v5/config"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/filemode"
	"github.com/go-git/go-git/v5/plumbing/object"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

const (
	// MaxSubmodules caps the submodules of one snapshot (all levels); MaxSubmoduleDepth the nesting (1 = a submodule
	// of the repository itself).
	MaxSubmodules     = 50
	MaxSubmoduleDepth = 3
	maxGitmodules     = 64 << 10
)

// submodules fetches the gitlinks of t that .gitmodules lists and mounts their trees at their paths (prefix = path
// of t in the snapshot, for messages). A gitlink without a .gitmodules entry stays a skipped gitlink. Every
// submodule is fetched with depth 1 at its gitlink commit; level is the nesting of t's submodules.
func (f *fetcher) submodules(t *treeFS, r Remote, prefix string, level int) error {
	data, ok, err := t.smallFile(".gitmodules", maxGitmodules)
	if err != nil {
		return fmt.Errorf("git: %s: %w", path.Join(prefix, ".gitmodules"), err)
	}
	if !ok {
		return nil
	}
	mods := config.NewModules()
	if err := mods.Unmarshal(data); err != nil {
		return fmt.Errorf("git: %s cannot be read: %v", path.Join(prefix, ".gitmodules"), err)
	}
	names := make([]string, 0, len(mods.Submodules))
	for n := range mods.Submodules {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, name := range names {
		sm := mods.Submodules[name]
		p := path.Clean(strings.TrimSpace(sm.Path))
		full := path.Join(prefix, p)
		if sm.Path == "" || p == "." || !fs.ValidPath(p) {
			f.note("submodule %q of %s has no valid path; skipped", name, cmpOrRoot(prefix))
			continue
		}
		e, err := t.entry(p)
		if err != nil || e.Mode != filemode.Submodule {
			f.note("submodule %s is listed in .gitmodules but the commit has no submodule there; skipped", full)
			continue
		}
		if level > MaxSubmoduleDepth {
			return fmt.Errorf("submodule %s: submodules nested deeper than %d levels are not supported", full, MaxSubmoduleDepth)
		}
		sr, err := submoduleRemote(r, sm.URL)
		if err != nil {
			return fmt.Errorf("submodule %s: %w", full, err)
		}
		sha := e.Hash.String()
		key := sr.URL.String() + " " + sha
		sub := f.seen[key]
		if sub == nil {
			if f.modules >= MaxSubmodules {
				return fmt.Errorf("submodule %s: more than %d submodules are not supported", full, MaxSubmodules)
			}
			f.modules++
			if sub, err = f.fetchSubmodule(sr, sha, full); err != nil {
				return err
			}
			f.seen[key] = sub
			f.mountOf[sub] = mountInfo{r: sr}
			f.note("submodule %s: %s at %s", full, sr.URL.String(), sha[:12])
			if err := f.submodules(sub, sr, full, level+1); err != nil {
				return err
			}
		}
		if t.mounts == nil {
			t.mounts = map[string]*treeFS{}
		}
		t.mounts[p] = sub
	}
	return nil
}

func cmpOrRoot(prefix string) string {
	if prefix == "" {
		return "the repository"
	}
	return prefix
}

// fetchSubmodule fetches commit sha of r: first "want <sha>" with depth 1; a server that refuses it gets a depth-1
// clone of its default branch, which must have sha as its head.
func (f *fetcher) fetchSubmodule(r Remote, sha, full string) (*treeFS, error) {
	dir := filepath.Join(f.dir, "npme-modules", strconv.Itoa(f.modules)+".git")
	repo, err := f.fetchCommit(r, dir, sha)
	if err != nil {
		mapped := mapErr(f.ctx, err)
		if !refused(mapped) {
			return nil, fmt.Errorf("submodule %s (%s): %w", full, r.URL.String(), mapped)
		}
		f.closeLast()
		if err := os.RemoveAll(dir); err != nil {
			return nil, fmt.Errorf("git: %w", err)
		}
		repo, err = f.clone(r, dir, "")
		if err != nil {
			return nil, fmt.Errorf("submodule %s (%s): %w", full, r.URL.String(), mapErr(f.ctx, err))
		}
	}
	commit, err := repo.CommitObject(plumbing.NewHash(sha))
	if err != nil {
		return nil, fmt.Errorf("submodule %s: the server of %s does not allow fetching commit %s, and it is not the head of the default branch; "+
			"push the submodule commit to the default branch of the submodule or turn off submodules for this source", full, r.URL.String(), sha[:12])
	}
	tree, err := commit.Tree()
	if err != nil {
		return nil, fmt.Errorf("submodule %s: read tree: %w", full, err)
	}
	return &treeFS{root: tree, store: repo.Storer, mtime: f.mtime, lim: f.lim}, nil
}

// refused reports whether a mapped fetch error may come from a server that does not serve single commits: not an
// authentication, not-found, host key, size, reachability or context error.
func refused(err error) bool {
	var he *HostKeyError
	switch {
	case errors.As(err, &he), errors.Is(err, ErrAuth), errors.Is(err, ErrRepoNotFound), errors.Is(err, ErrTooLarge),
		errors.Is(err, ErrUnreachable), errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return false
	}
	return true
}

// closeLast closes the storage opened last (the failed fetch) so its folder can be removed.
func (f *fetcher) closeLast() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if n := len(f.closers); n > 0 {
		f.closers[n-1]()
		f.closers = f.closers[:n-1]
	}
}

// submoduleRemote resolves the URL of a submodule against its parent (Ruling P18-1): "./" and "../" URLs are relative
// to the parent's URL like git resolves them; https, ssh:// and user@host:path are allowed, http only when the parent
// uses http on the same host, file only below a file parent (tests). The parent's credentials are used only for a
// submodule on the same host and owner (first path segment) with a matching scheme.
func submoduleRemote(parent Remote, raw string) (Remote, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return Remote{}, errors.New("its URL in .gitmodules is empty")
	}
	if strings.HasPrefix(raw, "./") || strings.HasPrefix(raw, "../") {
		var err error
		if raw, err = resolveRelative(parent.URL, raw); err != nil {
			return Remote{}, err
		}
	}
	u, err := ParseURL(raw, parent.URL.Scheme == "file")
	if err != nil {
		var ve *hosts.ValidationError
		if errors.As(err, &ve) {
			return Remote{}, fmt.Errorf("its URL %q is not supported (%s)", raw, ve.Reason)
		}
		return Remote{}, err
	}
	if u.Scheme == "http" && (parent.URL.Scheme != "http" || parent.URL.Host != u.Host) {
		return Remote{}, fmt.Errorf("its URL %q uses http; only https, ssh and user@host:path URLs are allowed", raw)
	}
	same := sameOwner(parent.URL, u)
	out := Remote{URL: u, Auth: Auth{Kind: "none"}, Submodules: parent.Submodules, LFS: parent.LFS}
	switch {
	case u.Scheme == "ssh" && same && parent.Auth.Kind == "ssh_key":
		out.Auth = parent.Auth
	case u.Scheme == "ssh":
		return Remote{}, fmt.Errorf("its URL %s needs SSH credentials, and only a submodule on the same host and owner as an SSH source "+
			"uses the source's deploy key; use an https URL for a public submodule, or a relative URL (../name.git)", u.String())
	case u.Scheme == "https" && same && parent.Auth.Kind == "token":
		out.Auth = parent.Auth
	}
	return out, nil
}

// resolveRelative resolves a "./" or "../" URL against the parent URL, which counts as a folder (git's rule): "../b"
// next to https://host/o/a.git is https://host/o/b.
func resolveRelative(base RepoURL, rel string) (string, error) {
	p := strings.TrimSuffix(base.Path, "/")
	for {
		switch {
		case strings.HasPrefix(rel, "./"):
			rel = rel[2:]
			continue
		case strings.HasPrefix(rel, "../"):
			rel = rel[3:]
			i := strings.LastIndex(p, "/")
			if i < 0 {
				return "", fmt.Errorf("its relative URL goes above the repository host")
			}
			p = p[:i]
			continue
		}
		break
	}
	if rel == "" || strings.HasPrefix(rel, "/") {
		return "", errors.New("its relative URL names no repository")
	}
	b := base
	b.Path = p + "/" + rel
	return b.String(), nil
}

// sameOwner reports whether a and b are on the same host with the same first path segment (the owner on GitHub,
// GitLab, Gitea and Forgejo; case-insensitive). Two file URLs are the same (tests).
func sameOwner(a, b RepoURL) bool {
	if a.Scheme == "file" || b.Scheme == "file" {
		return a.Scheme == b.Scheme
	}
	return a.Host == b.Host && strings.EqualFold(owner(a.Path), owner(b.Path))
}

func owner(p string) string {
	first, _, ok := strings.Cut(strings.TrimPrefix(p, "/"), "/")
	if !ok {
		return ""
	}
	return first
}

// smallFile returns the content of the regular file name of t (not through mounts) when it exists and has at most
// max bytes; ok false when it is missing or not a regular file.
func (t *treeFS) smallFile(name string, max int64) ([]byte, bool, error) {
	e, err := t.entry(name)
	if err != nil || (e.Mode != filemode.Regular && e.Mode != filemode.Executable && e.Mode != filemode.Deprecated) {
		return nil, false, nil
	}
	b, err := object.GetBlob(t.store, e.Hash)
	if err != nil {
		return nil, false, err
	}
	if b.Size > max {
		return nil, false, fmt.Errorf("larger than %d bytes", max)
	}
	r, err := b.Reader()
	if err != nil {
		return nil, false, err
	}
	defer r.Close()
	data, err := io.ReadAll(io.LimitReader(r, max))
	return data, err == nil, err
}
