// Package webui serves the embedded single-page web UI (built by Vite into dist).
package webui

import (
	"bytes"
	"crypto/rand"
	"embed"
	"encoding/base64"
	"io"
	"io/fs"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"
)

// NoncePlaceholder is the CSP nonce Vite writes into index.html (html.cspNonce). Every response of index.html
// replaces each occurrence with a fresh nonce.
const NoncePlaceholder = "__NPME_CSP_NONCE__"

const (
	cachePolicyAssets = "public, max-age=31536000, immutable"
	cachePolicyOther  = "no-cache"
	notBuilt          = `UI not built. Use the container image or run "make web".`
)

// embedded holds the Vite build. Without a build it contains only dist/.gitkeep ("all:" embeds dot files, so
// the directive also compiles then).
//
//go:embed all:dist
var embedded embed.FS

// Handler serves the embedded build.
func Handler() http.Handler {
	sub, err := fs.Sub(embedded, "dist")
	if err != nil {
		panic(err) // "dist" is a valid path; fs.Sub fails only on invalid paths
	}
	return New(sub)
}

// New serves the UI from fsys, whose root holds the build output (index.html, assets/, ...).
// /assets/<file> serves the file or 404; /assets itself and paths with a segment that starts with "." are 404. Other paths serve an existing file of the build root, and every other
// path serves index.html, so the client router handles it.
func New(fsys fs.FS) http.Handler {
	h := &handler{fsys: fsys}
	if b, err := fs.ReadFile(fsys, "index.html"); err == nil {
		h.index = bytes.Split(b, []byte(NoncePlaceholder))
	}
	return h
}

type handler struct {
	fsys  fs.FS
	index [][]byte // index.html split at NoncePlaceholder; nil without a build
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	setSecurityHeaders(w.Header())
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "Method not allowed.", http.StatusMethodNotAllowed)
		return
	}
	if h.index == nil {
		http.Error(w, notBuilt, http.StatusServiceUnavailable)
		return
	}
	name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	if name == "assets" || hasDotSegment(name) {
		http.Error(w, "Not found.", http.StatusNotFound)
		return
	}
	if strings.HasPrefix(name, "assets/") {
		if !h.serveFile(w, r, name, cachePolicyAssets) {
			http.Error(w, "Not found.", http.StatusNotFound)
		}
		return
	}
	if name != "" && name != "index.html" && h.serveFile(w, r, name, cachePolicyOther) {
		return
	}
	h.serveIndex(w, r)
}

// hasDotSegment reports whether a segment of name starts with "." (e.g. .gitkeep): such files are never served.
func hasDotSegment(name string) bool {
	return strings.HasPrefix(name, ".") || strings.Contains(name, "/.")
}

// serveFile serves the regular file name of the build with the given Cache-Control. It reports false, without
// writing anything, when name is not a regular file.
func (h *handler) serveFile(w http.ResponseWriter, r *http.Request, name, cacheControl string) bool {
	if !fs.ValidPath(name) {
		return false
	}
	f, err := h.fsys.Open(name)
	if err != nil {
		return false
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return false
	}
	rs, ok := f.(io.ReadSeeker)
	if !ok {
		b, err := io.ReadAll(f)
		if err != nil {
			return false
		}
		rs = bytes.NewReader(b)
	}
	w.Header().Set("Cache-Control", cacheControl)
	http.ServeContent(w, r, name, time.Time{}, rs)
	return true
}

// serveIndex answers with index.html, a fresh CSP nonce in place of every NoncePlaceholder and the matching CSP.
func (h *handler) serveIndex(w http.ResponseWriter, r *http.Request) {
	nonce := newNonce()
	body := bytes.Join(h.index, []byte(nonce))
	hdr := w.Header()
	hdr.Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'nonce-"+nonce+"'; style-src 'self' 'nonce-"+nonce+
		"'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
	hdr.Set("Content-Type", "text/html; charset=utf-8")
	hdr.Set("Cache-Control", cachePolicyOther)
	hdr.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}

// newNonce returns 16 random bytes, base64 (standard encoding).
func newNonce() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b) // crypto/rand.Read never fails
	return base64.StdEncoding.EncodeToString(b)
}

// setSecurityHeaders sets the headers every admin response carries.
func setSecurityHeaders(h http.Header) {
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
}
