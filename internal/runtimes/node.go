package runtimes

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	nodeIndexTTL     = 24 * time.Hour
	nodeRefreshMin   = time.Minute // a refresh within this time returns the cached index
	nodeMinMajor     = 20
	maxNodeIndex     = 16 << 20
	maxNodeChecksums = 1 << 20
)

var (
	// nodeVersionRe accepts release versions only (no alpha, rc or nightly builds).
	nodeVersionRe = regexp.MustCompile(`^v(\d+)\.\d+\.\d+$`)
	versionRe     = regexp.MustCompile(`^\d+\.\d+\.\d+$`)
)

// nodeArch is the Node.js name of a Go architecture ("" = no official build).
func nodeArch(goarch string) string {
	switch goarch {
	case "amd64":
		return "x64"
	case "arm64":
		return "arm64"
	}
	return ""
}

type nodeIndexEntry struct {
	Version string          `json:"version"`
	LTS     json.RawMessage `json:"lts"` // false or the codename
	Files   []string        `json:"files"`
}

// nodeReleases returns the installable Node.js versions (cached 24 h; refresh fetches again, at most once per
// minute). One fetch runs at a time: concurrent callers wait for it. A failed fetch falls back to an older cache
// unless refresh is set.
func (m *Manager) nodeReleases(ctx context.Context, refresh bool) ([]Available, error) {
	for {
		m.mu.Lock()
		cached, fetched, running := m.nodeIndex, m.nodeFetched, m.nodeFetch
		age := m.now().Sub(fetched)
		if !fetched.IsZero() && (age < nodeRefreshMin || (!refresh && age < nodeIndexTTL)) {
			m.mu.Unlock()
			return cached, nil
		}
		if running != nil {
			m.mu.Unlock()
			select {
			case <-running:
				continue // use what that fetch stored
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		done := make(chan struct{})
		m.nodeFetch = done
		m.mu.Unlock()
		rels, err := m.fetchNodeIndex(ctx)
		m.mu.Lock()
		m.nodeFetch = nil
		if err == nil {
			m.nodeIndex, m.nodeFetched = rels, m.now()
		}
		close(done)
		m.mu.Unlock()
		if err != nil {
			if !refresh && !fetched.IsZero() {
				m.log.Warn("refresh the Node.js index; using the cached one", "error", err)
				return cached, nil
			}
			return nil, err
		}
		return rels, nil
	}
}

// fetchNodeIndex reads index.json: release versions with major >= 20 and a Linux build for this architecture,
// newest first.
func (m *Manager) fetchNodeIndex(ctx context.Context) ([]Available, error) {
	b, err := m.fetchSmall(ctx, m.nodeBase+"/index.json", maxNodeIndex)
	if err != nil {
		return nil, err
	}
	var ents []nodeIndexEntry
	if err := json.Unmarshal(b, &ents); err != nil {
		return nil, &downloadError{"the Node.js index is not valid JSON"}
	}
	want := "linux-" + nodeArch(m.arch)
	out := []Available{}
	for _, e := range ents {
		mm := nodeVersionRe.FindStringSubmatch(e.Version)
		if mm == nil {
			continue
		}
		if major, err := strconv.Atoi(mm[1]); err != nil || major < nodeMinMajor {
			continue
		}
		if nodeArch(m.arch) == "" || !contains(e.Files, want) {
			continue
		}
		var lts string
		if json.Unmarshal(e.LTS, &lts) != nil {
			lts = ""
		}
		out = append(out, Available{Kind: KindNode, Version: strings.TrimPrefix(e.Version, "v"), LTS: lts})
	}
	return out, nil
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// findNode checks that version is an installable Node.js version.
func (m *Manager) findNode(ctx context.Context, version string) error {
	if !versionRe.MatchString(version) {
		return ErrNotFound
	}
	rels, err := m.nodeReleases(ctx, false)
	if err != nil {
		return err
	}
	for _, r := range rels {
		if r.Version == version {
			return nil
		}
	}
	return ErrNotFound
}

// installNode downloads node-v<v>-linux-<arch>.tar.gz, checks it against SHASUMS256.txt of the same release
// (signed by a Node.js release key, SHASUMS256.txt.sig), unpacks it and moves it into place.
func (m *Manager) installNode(ctx context.Context, version string) (row, error) {
	name := fmt.Sprintf("node-v%s-linux-%s.tar.gz", version, nodeArch(m.arch))
	base := m.nodeBase + "/v" + version + "/"
	sums, err := m.fetchSmall(ctx, base+"SHASUMS256.txt", maxNodeChecksums)
	if err != nil {
		return row{}, err
	}
	sig, err := m.fetchSmall(ctx, base+"SHASUMS256.txt.sig", maxNodeSignature)
	if err != nil && !IsDownloadError(err) {
		return row{}, err
	}
	if err != nil || verifyNodeSums(m.nodeKeys, sums, sig) != nil {
		return row{}, errNodeUnsigned(version)
	}
	want := ""
	for _, line := range strings.Split(string(sums), "\n") {
		if f := strings.Fields(line); len(f) == 2 && f[1] == name && isHex64(strings.ToLower(f[0])) {
			want = strings.ToLower(f[0])
			break
		}
	}
	if want == "" {
		return row{}, &downloadError{"SHASUMS256.txt has no checksum for " + name}
	}
	f, size, err := m.fetchVerified(ctx, base+name, want, name, "SHASUMS256.txt")
	if err != nil {
		return row{}, err
	}
	defer f.Close()
	stage := filepath.Join(m.tmpDir(), "node-"+version)
	st, err := m.extract(ctx, f, size, stage)
	if err != nil {
		return row{}, err
	}
	if fi, err := os.Lstat(filepath.Join(stage, "bin", "node")); err != nil || !fi.Mode().IsRegular() || fi.Mode()&0o111 == 0 {
		return row{}, fmt.Errorf("%w: the archive has no executable bin/node", errContent)
	}
	if err := m.place(KindNode, version, stage); err != nil {
		return row{}, err
	}
	return row{Kind: KindNode, Version: version, Arch: m.arch, Status: StatusInstalled, SizeBytes: st.Bytes, SHA256: want, SourceURL: base + name}, nil
}
