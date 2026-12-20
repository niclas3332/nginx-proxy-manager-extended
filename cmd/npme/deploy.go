package main

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/lockfile"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/tlsself"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/version"
)

const deployUsage = `usage: npme deploy --site <name|id> [options] <folder|archive>
       npme deploy --site <name|id> --list | --rollback | --activate-version <version>
       npme deploy --app <name|id> [--label <text>] [--no-activate] [--dry-run] [--no-wait] [--timeout 15m] <folder|archive>
       add --instance <name|id> to any of them to deploy to an instance of the fleet through its controller

--lockfile <file> (only with --site and a folder, repeatable, at most 5) adds a lockfile as .npme/<name> for the
security scan; .npme/ is never served. Allowed names: package-lock.json, npm-shrinkwrap.json, pnpm-lock.yaml,
yarn.lock, bun.lock, composer.lock, and package.json (tells dev from prod
dependencies for yarn.lock). The folder needs index.html at its top.

The token comes from NPME_TOKEN or --token-file (never from an argument). The address of the admin UI comes
from NPME_URL or --url; --deploy-url <https://domain/api/deploy> uses the public deploy endpoint of a site host
instead (upload only; for an app it waits on the server until the build is done). Addresses must be https; plain http is only accepted for localhost or with --allow-http.

--instance <name|id> deploys to an instance of a fleet: NPME_URL/--url or --deploy-url then point at the
controller, which forwards the upload to the instance (the token of the controller needs sites:deploy or
apps:deploy on all resources). With --url, --list, --rollback, --activate-version and the build wait of an app
also go through the controller.`

// deploy runs "npme deploy": it uploads a folder (packed as tar.gz while streaming) or an archive file to a
// site, or lists, activates and rolls back versions. getenv gives NPME_TOKEN and NPME_URL; out gets the result lines.
func deploy(ctx context.Context, getenv func(string) string, args []string, out io.Writer) error {
	flags := flag.NewFlagSet("deploy", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var (
		site, app, baseURL, deployURL, tokenFile, label, fingerprint, activateVersion, instance string
		noActivate, dryRun, list, rollback, insecure, allowHTTP, noWait                         bool
		timeout                                                                                 time.Duration
	)
	flags.StringVar(&site, "site", "", "")
	flags.StringVar(&instance, "instance", "", "")
	flags.StringVar(&app, "app", "", "")
	flags.BoolVar(&noWait, "no-wait", false, "")
	flags.DurationVar(&timeout, "timeout", 15*time.Minute, "")
	flags.StringVar(&baseURL, "url", "", "")
	flags.StringVar(&deployURL, "deploy-url", "", "")
	flags.StringVar(&tokenFile, "token-file", "", "")
	flags.StringVar(&label, "label", "", "")
	flags.StringVar(&fingerprint, "fingerprint", "", "")
	flags.StringVar(&activateVersion, "activate-version", "", "")
	flags.BoolVar(&noActivate, "no-activate", false, "")
	flags.BoolVar(&dryRun, "dry-run", false, "")
	flags.BoolVar(&list, "list", false, "")
	flags.BoolVar(&rollback, "rollback", false, "")
	flags.BoolVar(&insecure, "insecure", false, "")
	flags.BoolVar(&allowHTTP, "allow-http", false, "")
	var lockfiles []string
	flags.Func("lockfile", "", func(v string) error { lockfiles = append(lockfiles, v); return nil })
	// Flags may come before and after the path.
	var paths []string
	rest := args
	for {
		if err := flags.Parse(rest); err != nil {
			return fmt.Errorf("%w\n%s", err, deployUsage)
		}
		if flags.NArg() == 0 {
			break
		}
		paths = append(paths, flags.Arg(0))
		rest = flags.Args()[1:]
	}
	if site != "" && app != "" {
		return fmt.Errorf("use --site or --app, not both\n%s", deployUsage)
	}
	if site != "" {
		var appOnly []string
		flags.Visit(func(f *flag.Flag) {
			if f.Name == "no-wait" || f.Name == "timeout" {
				appOnly = append(appOnly, "--"+f.Name)
			}
		})
		if len(appOnly) > 0 {
			return usageError{fmt.Errorf("%s only work with --app (a site deploy is done when the upload ends)\n%s", strings.Join(appOnly, " and "), deployUsage)}
		}
	}
	if site == "" && app == "" {
		return fmt.Errorf("--site or --app is required\n%s", deployUsage)
	}
	if app != "" && (list || rollback || activateVersion != "") {
		return fmt.Errorf("--app only supports an upload (--list, --rollback and --activate-version are for --site)\n%s", deployUsage)
	}
	if len(lockfiles) > 0 {
		if app != "" {
			return errors.New("--lockfile is for --site (apps keep their lockfiles in the upload)")
		}
		if err := checkLockfileArgs(lockfiles); err != nil {
			return err
		}
	}
	if timeout <= 0 {
		return errors.New("--timeout must be positive")
	}
	modes := 0
	for _, on := range []bool{list, rollback, activateVersion != ""} {
		if on {
			modes++
		}
	}
	upload := modes == 0
	if len(lockfiles) > 0 && !upload {
		return errors.New("--lockfile only works with an upload")
	}
	if modes > 1 || (!upload && len(paths) > 0) || (upload && len(paths) != 1) {
		return fmt.Errorf("give exactly one of: a folder or archive, --list, --rollback, --activate-version\n%s", deployUsage)
	}
	if insecure && fingerprint != "" {
		return errors.New("use either --insecure or --fingerprint")
	}
	if flagSet(flags, "instance") && strings.TrimSpace(instance) == "" {
		return errors.New("--instance needs the name or ID of an instance")
	}

	token := ""
	if tokenFile != "" {
		b, err := os.ReadFile(tokenFile)
		if err != nil {
			return fmt.Errorf("read the token file: %w", err)
		}
		token = strings.TrimSpace(string(b))
	} else {
		token = strings.TrimSpace(getenv("NPME_TOKEN"))
	}
	if token == "" {
		return errors.New("set NPME_TOKEN or --token-file")
	}
	if deployURL != "" && !upload {
		return errors.New("--deploy-url only works for an upload (use --url or NPME_URL for --list, --rollback and --activate-version)")
	}
	if upload && deployURL != "" {
		if _, err := checkURL(deployURL, allowHTTP); err != nil {
			return fmt.Errorf("--deploy-url: %w", err)
		}
	} else {
		if baseURL == "" {
			baseURL = getenv("NPME_URL")
		}
		if baseURL == "" {
			return errors.New("set NPME_URL or --url (or --deploy-url for an upload)")
		}
		u, err := checkURL(baseURL, allowHTTP)
		if err != nil {
			return fmt.Errorf("NPME_URL/--url: %w", err)
		}
		baseURL = strings.TrimRight(u.String(), "/")
	}

	client := &http.Client{
		// No overall timeout (an upload takes as long as it takes); a redirect would send the token elsewhere.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	switch {
	case insecure:
		tc.InsecureSkipVerify = true //nolint:gosec // explicit --insecure
	case fingerprint != "":
		want := normalizeFingerprint(fingerprint)
		tc.InsecureSkipVerify = true //nolint:gosec // VerifyConnection pins the certificate instead
		tc.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 || normalizeFingerprint(tlsself.Fingerprint(cs.PeerCertificates[0].Raw)) != want {
				return errors.New("the server certificate does not match --fingerprint")
			}
			return nil
		}
	}
	// An app upload is answered after the extraction (with --deploy-url after the build: up to 540 s).
	headerTimeout := 30 * time.Second
	if app != "" {
		headerTimeout = 10 * time.Minute
	}
	client.Transport = &http.Transport{TLSClientConfig: tc, ResponseHeaderTimeout: headerTimeout, Proxy: http.ProxyFromEnvironment}

	// Status polls are short GETs: their own client ends each one after 30 s (the upload client waits up to 10 min).
	poll := &http.Client{Transport: client.Transport, CheckRedirect: client.CheckRedirect, Timeout: 30 * time.Second}
	c := &deployClient{client: client, poll: poll, token: token, out: out}
	if instance != "" && deployURL == "" {
		// through the controller's proxy: every path of the instance's API below /api/v1/fleet/instances/<id>
		var err error
		if baseURL, err = c.instanceBase(ctx, baseURL, instance); err != nil {
			return err
		}
	}
	if app != "" {
		return deployApp(ctx, c, appDeployArgs{
			app: app, baseURL: baseURL, deployURL: deployURL, instance: instance, label: label, path: paths[0],
			activate: !noActivate, dryRun: dryRun, wait: !noWait, timeout: timeout,
		})
	}
	sitePath := baseURL + "/api/v1/sites/" + url.PathEscape(site)
	q := url.Values{}
	if dryRun {
		q.Set("dry_run", "true")
	}
	switch {
	case list:
		return c.list(ctx, sitePath+"/versions")
	case rollback:
		return c.change(ctx, sitePath+"/rollback?"+q.Encode())
	case activateVersion != "":
		return c.change(ctx, sitePath+"/versions/"+url.PathEscape(activateVersion)+"/activate?"+q.Encode())
	}

	q.Set("activate", strconv.FormatBool(!noActivate))
	if label != "" {
		q.Set("label", label)
	}
	target := sitePath + "/versions?" + q.Encode()
	if deployURL != "" {
		q.Set("site", site)
		if instance != "" {
			q.Set("instance", instance)
		}
		target = deployURL + "?" + q.Encode()
	} else if instance != "" {
		q.Set("source", "push") // like --deploy-url: the version shows it was pushed
		target = sitePath + "/versions?" + q.Encode()
	}
	body, err := openArchive(paths[0], lockfiles)
	if err != nil {
		return err
	}
	defer body.Close()
	return c.upload(ctx, target, body)
}

// flagSet reports whether the flag was given on the command line.
func flagSet(flags *flag.FlagSet, name string) bool {
	set := false
	flags.Visit(func(f *flag.Flag) { set = set || f.Name == name })
	return set
}

// instanceBase returns the address below which the controller at baseURL proxies the API of the fleet instance
// with this ID or name (list-fleet-instances resolves a name to the ID).
func (c *deployClient) instanceBase(ctx context.Context, baseURL, ref string) (string, error) {
	var res struct {
		Role      string `json:"role"`
		Instances []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"instances"`
	}
	if err := c.getJSON(ctx, baseURL+"/api/v1/fleet/instances", &res); err != nil {
		return "", fmt.Errorf("list the fleet instances: %w", err)
	}
	if res.Role != "controller" {
		return "", errors.New("--instance needs the address of a fleet controller in NPME_URL or --url")
	}
	id := ""
	for _, i := range res.Instances {
		if i.ID == ref {
			id = i.ID
		}
	}
	for _, i := range res.Instances {
		if id == "" && i.Name == ref {
			id = i.ID
		}
	}
	if id == "" {
		return "", fmt.Errorf("the controller has no instance %q (a token without scopes on all resources sees none)", clean(ref, 100))
	}
	return baseURL + "/api/v1/fleet/instances/" + url.PathEscape(id), nil
}

// usageError is a wrong combination of arguments: "npme deploy" exits with code 2.
type usageError struct{ error }

func (e usageError) Unwrap() error { return e.error }

func checkURL(s string, allowHTTP bool) (*url.URL, error) {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, errors.New("must be an https address like https://npme.example.com:8081")
	}
	if u.Scheme == "http" && !allowHTTP && !isLoopbackHost(u.Hostname()) {
		return nil, errors.New("http would send the token in clear text; use https, or add --allow-http if you accept that")
	}
	if u.RawQuery != "" || u.User != nil {
		return nil, errors.New("must not contain a query or credentials")
	}
	return u, nil
}

func isLoopbackHost(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// clean removes control characters from server text and caps its length.
func clean(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	if r := []rune(s); len(r) > max {
		s = string(r[:max]) + "…"
	}
	return s
}

func normalizeFingerprint(s string) string {
	return strings.ToUpper(strings.NewReplacer(":", "", " ", "").Replace(strings.TrimSpace(s)))
}

type deployClient struct {
	client *http.Client
	poll   *http.Client // status polls (getJSON); nil = client
	token  string
	out    io.Writer
}

type deployVersion struct {
	ID        string `json:"id"`
	Number    int    `json:"number"`
	Label     string `json:"label"`
	Files     int    `json:"files"`
	SizeBytes int64  `json:"size_bytes"`
	Active    bool   `json:"active"`
	Previous  bool   `json:"previous"`
}

func (c *deployClient) do(ctx context.Context, method, target string, body io.Reader) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("User-Agent", "npme-cli/"+version.Version)
	if body != nil {
		req.Header.Set("Content-Type", "application/octet-stream")
	}
	resp, err := c.client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // the URL contains the query, not the token, but keep the message short
		}
		return nil, err
	}
	if resp.StatusCode >= 300 {
		defer resp.Body.Close()
		return nil, problemError(resp)
	}
	return resp, nil
}

// problemError turns an error answer into "<detail> (<code>) — <hint>". Other bodies are never echoed.
func problemError(resp *http.Response) error {
	var p struct {
		Detail string `json:"detail"`
		Code   string `json:"code"`
		Hint   string `json:"hint"`
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	msg := fmt.Sprintf("HTTP %d", resp.StatusCode)
	if json.Unmarshal(b, &p) == nil && p.Detail != "" {
		msg = clean(p.Detail, 300)
		if p.Code != "" {
			msg += " (" + clean(p.Code, 60) + ")"
		}
		if p.Hint != "" {
			msg += " — " + clean(p.Hint, 300)
		}
	}
	if ra := clean(resp.Header.Get("Retry-After"), 20); ra != "" {
		msg += " [retry after " + ra + " s]"
	}
	return errors.New(msg)
}

func (c *deployClient) upload(ctx context.Context, target string, body io.Reader) error {
	resp, err := c.do(ctx, http.MethodPost, target, body)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var res struct {
		Version   deployVersion `json:"version"`
		Activated bool          `json:"activated"`
		DryRun    bool          `json:"dry_run"`
		URLs      []string      `json:"urls"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&res); err != nil {
		return fmt.Errorf("read the answer: %w", err)
	}
	state := "stored, not live"
	switch {
	case res.DryRun:
		state = "dry run, nothing stored"
	case res.Activated:
		state = "live"
	}
	fmt.Fprintf(c.out, "Version %d (%d files, %d bytes): %s\n", res.Version.Number, res.Version.Files, res.Version.SizeBytes, state)
	for _, u := range res.URLs {
		fmt.Fprintln(c.out, clean(u, 2048))
	}
	return nil
}

func (c *deployClient) list(ctx context.Context, target string) error {
	resp, err := c.do(ctx, http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var res struct {
		Versions []deployVersion `json:"versions"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&res); err != nil {
		return fmt.Errorf("read the answer: %w", err)
	}
	for _, v := range res.Versions {
		marker := ""
		switch {
		case v.Active:
			marker = "live"
		case v.Previous:
			marker = "previous"
		}
		fmt.Fprintf(c.out, "%d\t%s\t%s\t%d files\t%d bytes\t%s\n", v.Number, clean(v.ID, 100), clean(v.Label, 200), v.Files, v.SizeBytes, marker)
	}
	return nil
}

func (c *deployClient) change(ctx context.Context, target string) error {
	resp, err := c.do(ctx, http.MethodPost, strings.TrimSuffix(target, "?"), nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var res struct {
		Version   deployVersion `json:"version"`
		Activated bool          `json:"activated"`
		DryRun    bool          `json:"dry_run"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&res); err != nil {
		return fmt.Errorf("read the answer: %w", err)
	}
	if res.DryRun {
		fmt.Fprintf(c.out, "Dry run: version %d would be live.\n", res.Version.Number)
	} else {
		fmt.Fprintf(c.out, "Version %d is live.\n", res.Version.Number)
	}
	return nil
}

// skipDeployEntry reports entries that never belong on a site: version control, macOS metadata.
func skipDeployEntry(name string) bool {
	return name == ".git" || name == ".DS_Store" || name == "__MACOSX" || strings.HasPrefix(name, "._")
}

// openArchive returns the body for path: an archive file as it is, a folder as a tar.gz that is created while
// the request is sent. Symlinks and other non-regular files in a folder are an error (checked before sending).
// lockfiles (site deploys only) are added as .npme/<base name>.
func openArchive(path string, lockfiles []string) (io.ReadCloser, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		if len(lockfiles) > 0 {
			return nil, errors.New("--lockfile works with a directory; put the lockfile into .npme/ of the archive")
		}
		return os.Open(path)
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	var files, dirs []string
	err = fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == "." {
			return nil
		}
		if skipDeployEntry(d.Name()) {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		switch {
		case d.IsDir():
			dirs = append(dirs, p)
		case d.Type().IsRegular():
			files = append(files, p)
		case d.Type()&fs.ModeSymlink != 0:
			return fmt.Errorf("%s is a symbolic link; replace it with the real file (links are not deployed)", filepath.FromSlash(p))
		default:
			return fmt.Errorf("%s is not a regular file", filepath.FromSlash(p))
		}
		return nil
	})
	if err != nil {
		root.Close()
		return nil, err
	}
	if len(files) == 0 {
		root.Close()
		return nil, errors.New("the folder has no files to deploy")
	}
	if len(lockfiles) > 0 {
		if !slices.Contains(files, "index.html") {
			root.Close()
			return nil, errors.New("--lockfile needs index.html at the top of the folder")
		}
		for _, l := range lockfiles {
			if slices.Contains(files, ".npme/"+filepath.Base(l)) {
				root.Close()
				return nil, fmt.Errorf("%s/.npme/%s exists", path, filepath.Base(l))
			}
		}
		if !slices.Contains(dirs, ".npme") {
			dirs = append(dirs, ".npme")
		}
	}
	pr, pw := io.Pipe()
	go func() {
		defer root.Close()
		pw.CloseWithError(writeTarGz(pw, root, dirs, files, lockfiles))
	}()
	return pr, nil
}

func writeTarGz(w io.Writer, root *os.Root, dirs, files, lockfiles []string) error {
	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)
	for _, d := range dirs {
		if err := tw.WriteHeader(&tar.Header{Name: d + "/", Typeflag: tar.TypeDir, Mode: 0o755}); err != nil {
			return err
		}
	}
	for _, p := range files {
		if err := addFile(tw, root, p); err != nil {
			return err
		}
	}
	for _, l := range lockfiles {
		if err := addLockfile(tw, l); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return gz.Close()
}

// checkLockfileArgs validates the --lockfile values: count, allowed base name, regular file (no symlink), size.
func checkLockfileArgs(lockfiles []string) error {
	if len(lockfiles) > 5 {
		return errors.New("at most 5 --lockfile files")
	}
	seen := map[string]bool{}
	for _, l := range lockfiles {
		base := filepath.Base(l)
		if base == "bun.lockb" || (base != "package.json" && !slices.Contains(lockfile.Names, base)) {
			var allowed []string
			for _, n := range lockfile.Names {
				if n != "bun.lockb" {
					allowed = append(allowed, n)
				}
			}
			allowed = append(allowed, "package.json")
			return fmt.Errorf("--lockfile %s: the file name must be one of %s", base, strings.Join(allowed, ", "))
		}
		if seen[base] {
			return fmt.Errorf("--lockfile %s is given twice", base)
		}
		seen[base] = true
		fi, err := os.Lstat(l)
		if err != nil {
			return fmt.Errorf("--lockfile: %w", err)
		}
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("--lockfile %s is not a regular file (symbolic links are not followed)", l)
		}
		if fi.Size() > lockfile.MaxFileBytes {
			return fmt.Errorf("--lockfile %s is larger than %d MiB", l, lockfile.MaxFileBytes>>20)
		}
	}
	return nil
}

func addLockfile(tw *tar.Writer, p string) error {
	f, err := os.Open(p)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() > lockfile.MaxFileBytes {
		return fmt.Errorf("%s changed while packing", p)
	}
	if err := tw.WriteHeader(&tar.Header{Name: ".npme/" + filepath.Base(p), Typeflag: tar.TypeReg, Mode: 0o644, Size: info.Size(), ModTime: info.ModTime()}); err != nil {
		return err
	}
	n, err := io.Copy(tw, io.LimitReader(f, info.Size()))
	if err != nil {
		return err
	}
	if n != info.Size() {
		return fmt.Errorf("%s changed while packing", p)
	}
	return nil
}

func addFile(tw *tar.Writer, root *os.Root, p string) error {
	f, err := root.Open(p)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s changed while packing", filepath.FromSlash(p))
	}
	if err := tw.WriteHeader(&tar.Header{Name: p, Typeflag: tar.TypeReg, Mode: 0o644, Size: info.Size(), ModTime: info.ModTime()}); err != nil {
		return err
	}
	// A file that grows while packing would break the tar: copy exactly the announced size.
	n, err := io.Copy(tw, io.LimitReader(f, info.Size()))
	if err != nil {
		return err
	}
	if n != info.Size() {
		return fmt.Errorf("%s changed while packing", filepath.FromSlash(p))
	}
	return nil
}
