package analytics

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"
)

// maxDecompressed limits one decompressed database file.
const maxDecompressed = 1 << 30

// Geo is the result of a GeoIP lookup. All fields are empty without a database.
type Geo struct {
	Country, Region, City string
	ASN                   uint32
	ASNOrg                string
}

// GeoIP holds the city and ASN readers. Safe for concurrent use.
type GeoIP struct {
	mu   sync.RWMutex
	city *maxminddb.Reader
	asn  *maxminddb.Reader
}

func NewGeoIP() *GeoIP { return &GeoIP{} }

// Load opens <dir>/city.mmdb and <dir>/asn.mmdb if present and swaps them in.
// A missing file keeps the current reader for that database.
func (g *GeoIP) Load(dir string) error {
	var city, asn *maxminddb.Reader
	open := func(name string) (*maxminddb.Reader, error) {
		p := filepath.Join(dir, name)
		if _, err := os.Stat(p); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil, nil
			}
			return nil, err
		}
		r, err := maxminddb.Open(p)
		if err != nil {
			return nil, fmt.Errorf("open %s: %w", name, err)
		}
		return r, nil
	}
	var err error
	if city, err = open("city.mmdb"); err != nil {
		return err
	}
	if asn, err = open("asn.mmdb"); err != nil {
		if city != nil {
			_ = city.Close()
		}
		return err
	}
	g.mu.Lock()
	oldCity, oldASN := g.city, g.asn
	if city != nil {
		g.city = city
	} else {
		oldCity = nil
	}
	if asn != nil {
		g.asn = asn
	} else {
		oldASN = nil
	}
	g.mu.Unlock()
	if oldCity != nil {
		_ = oldCity.Close()
	}
	if oldASN != nil {
		_ = oldASN.Close()
	}
	return nil
}

type cityRecord struct {
	Country struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"country"`
	Subdivisions []struct {
		Names map[string]string `maxminddb:"names"`
	} `maxminddb:"subdivisions"`
	City struct {
		Names map[string]string `maxminddb:"names"`
	} `maxminddb:"city"`
}

type asnRecord struct {
	Number uint32 `maxminddb:"autonomous_system_number"`
	Org    string `maxminddb:"autonomous_system_organization"`
}

// Lookup returns the geo data for a. Region is the first subdivision.
func (g *GeoIP) Lookup(a netip.Addr) Geo {
	var out Geo
	if !a.IsValid() {
		return out
	}
	a = a.Unmap()
	g.mu.RLock()
	defer g.mu.RUnlock()
	if g.city != nil {
		var rec cityRecord
		if res := g.city.Lookup(a); res.Found() && res.Decode(&rec) == nil {
			out.Country = rec.Country.ISOCode
			out.City = rec.City.Names["en"]
			if len(rec.Subdivisions) > 0 {
				out.Region = rec.Subdivisions[0].Names["en"]
			}
		}
	}
	if g.asn != nil {
		var rec asnRecord
		if res := g.asn.Lookup(a); res.Found() && res.Decode(&rec) == nil {
			out.ASN = rec.Number
			out.ASNOrg = rec.Org
		}
	}
	return out
}

func (g *GeoIP) Close() error {
	g.mu.Lock()
	city, asn := g.city, g.asn
	g.city, g.asn = nil, nil
	g.mu.Unlock()
	var errs []error
	if city != nil {
		errs = append(errs, city.Close())
	}
	if asn != nil {
		errs = append(errs, asn.Close())
	}
	return errors.Join(errs...)
}

// GeoUpdater downloads the city and ASN databases (DB-IP Lite, or MaxMind
// GeoLite2 when account and key are set).
type GeoUpdater struct {
	Dir                        string
	Client                     *http.Client
	Now                        func() time.Time
	Log                        *slog.Logger
	MaxMindAccount, MaxMindKey string
	DBIPBase, MaxMindBase      string
	Validate                   func(path string) error
}

type geoFileState struct {
	Month        string `json:"month,omitempty"`
	LastModified string `json:"last_modified,omitempty"`
}

type geoState map[string]geoFileState // key: "city" | "asn"

var errNotFound = errors.New("not found")

func (u *GeoUpdater) logger() *slog.Logger {
	if u.Log != nil {
		return u.Log
	}
	return slog.Default()
}

func (u *GeoUpdater) loadState() geoState {
	st := geoState{}
	b, err := os.ReadFile(filepath.Join(u.Dir, "state.json"))
	if err == nil {
		_ = json.Unmarshal(b, &st)
	}
	if st == nil {
		st = geoState{}
	}
	return st
}

func (u *GeoUpdater) saveState(st geoState) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(u.Dir, "state-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	if err := os.Rename(name, filepath.Join(u.Dir, "state.json")); err != nil {
		os.Remove(name)
		return err
	}
	return nil
}

// Update downloads newer databases. changed is true if at least one file was
// replaced. An error for one database does not stop the other. It first
// deletes the *.tmp files an interrupted earlier run left in Dir.
func (u *GeoUpdater) Update(ctx context.Context) (changed bool, err error) {
	if err := os.MkdirAll(u.Dir, 0o700); err != nil {
		return false, err
	}
	if tmps, err := filepath.Glob(filepath.Join(u.Dir, "*.tmp")); err == nil {
		for _, p := range tmps {
			if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
				u.logger().Warn("geoip: remove leftover temp file", "file", filepath.Base(p), "error", err)
			}
		}
	}
	st := u.loadState()
	var errs []error
	for _, kind := range []string{"city", "asn"} {
		var ch bool
		var e error
		if u.MaxMindAccount != "" && u.MaxMindKey != "" {
			ch, e = u.updateMaxMind(ctx, kind, st)
		} else {
			ch, e = u.updateDBIP(ctx, kind, st)
		}
		if e != nil {
			errs = append(errs, fmt.Errorf("geoip %s: %w", kind, e))
			continue
		}
		if ch {
			changed = true
			if e := u.saveState(st); e != nil {
				errs = append(errs, e)
			}
		}
	}
	return changed, errors.Join(errs...)
}

func (u *GeoUpdater) now() time.Time {
	if u.Now != nil {
		return u.Now()
	}
	return time.Now()
}

func (u *GeoUpdater) client() *http.Client {
	if u.Client != nil {
		return u.Client
	}
	return &http.Client{Timeout: 10 * time.Minute}
}

func (u *GeoUpdater) updateDBIP(ctx context.Context, kind string, st geoState) (bool, error) {
	base := strings.TrimRight(u.DBIPBase, "/")
	if base == "" {
		base = "https://download.db-ip.com/free"
	}
	now := u.now().UTC()
	first := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	months := []string{first.Format("2006-01"), first.AddDate(0, -1, 0).Format("2006-01")}
	if st[kind].Month == months[0] {
		return false, nil
	}
	missing := 0
	for _, m := range months {
		if st[kind].Month == m {
			return false, nil
		}
		url := fmt.Sprintf("%s/dbip-%s-lite-%s.mmdb.gz", base, kind, m)
		tmp, _, err := u.fetch(ctx, url, "", false, func(r io.Reader) (io.Reader, error) {
			return gzip.NewReader(r)
		})
		if errors.Is(err, errNotFound) {
			missing++
			continue
		}
		if err != nil {
			return false, err
		}
		if err := u.install(tmp, kind); err != nil {
			return false, err
		}
		st[kind] = geoFileState{Month: m}
		u.logger().Info("geoip database updated", "db", kind, "source", "dbip", "month", m)
		return true, nil
	}
	if missing == len(months) {
		u.logger().Warn("geoip: DB-IP has no database for this or the last month; keeping the current one", "db", kind)
	}
	return false, nil
}

func (u *GeoUpdater) updateMaxMind(ctx context.Context, kind string, st geoState) (bool, error) {
	base := strings.TrimRight(u.MaxMindBase, "/")
	if base == "" {
		base = "https://download.maxmind.com"
	}
	if !strings.HasPrefix(base, "https://") { // the request carries the license key
		return false, errors.New("the MaxMind address must use https")
	}
	edition := map[string]string{"city": "GeoLite2-City", "asn": "GeoLite2-ASN"}[kind]
	url := fmt.Sprintf("%s/geoip/databases/%s/download?suffix=tar.gz", base, edition)
	tmp, lastMod, err := u.fetch(ctx, url, st[kind].LastModified, true, func(r io.Reader) (io.Reader, error) {
		gz, err := gzip.NewReader(r)
		if err != nil {
			return nil, err
		}
		// the entries before the .mmdb are read through as well: bound the whole unpacked stream
		tr := tar.NewReader(io.LimitReader(gz, maxDecompressed+1))
		for {
			h, err := tr.Next()
			if errors.Is(err, io.EOF) {
				return nil, errors.New("no .mmdb file in archive")
			}
			if err != nil {
				return nil, err
			}
			if h.Typeflag == tar.TypeReg && strings.HasSuffix(path.Base(h.Name), ".mmdb") {
				return tr, nil
			}
		}
	})
	if errors.Is(err, errNotModified) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := u.install(tmp, kind); err != nil {
		return false, err
	}
	st[kind] = geoFileState{LastModified: lastMod}
	u.logger().Info("geoip database updated", "db", kind, "source", "maxmind")
	return true, nil
}

var errNotModified = errors.New("not modified")

// fetch downloads url into a temp file in Dir (after unwrap) and returns its
// path. Errors never contain the URL or credentials.
func (u *GeoUpdater) fetch(ctx context.Context, url, ifModifiedSince string, auth bool, unwrap func(io.Reader) (io.Reader, error)) (string, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", "", errors.New("build request failed")
	}
	if auth {
		req.SetBasicAuth(u.MaxMindAccount, u.MaxMindKey)
		if ifModifiedSince != "" {
			req.Header.Set("If-Modified-Since", ifModifiedSince)
		}
	}
	resp, err := u.client().Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return "", "", ctx.Err()
		}
		var ue interface{ Unwrap() error }
		if errors.As(err, &ue) && ue.Unwrap() != nil {
			return "", "", fmt.Errorf("download failed: %w", ue.Unwrap())
		}
		return "", "", errors.New("download failed")
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotModified:
		return "", "", errNotModified
	case resp.StatusCode == http.StatusNotFound:
		return "", "", errNotFound
	case resp.StatusCode != http.StatusOK:
		return "", "", fmt.Errorf("download failed: HTTP %d", resp.StatusCode)
	}
	src, err := unwrap(resp.Body)
	if err != nil {
		return "", "", fmt.Errorf("unpack failed: %w", err)
	}
	f, err := os.CreateTemp(u.Dir, "download-*.tmp")
	if err != nil {
		return "", "", err
	}
	name := f.Name()
	n, err := io.Copy(f, io.LimitReader(src, maxDecompressed+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && n > maxDecompressed {
		err = errors.New("database exceeds 1 GiB")
	}
	if err != nil {
		os.Remove(name)
		return "", "", fmt.Errorf("download failed: %w", err)
	}
	return name, resp.Header.Get("Last-Modified"), nil
}

// install validates the temp file and renames it over <kind>.mmdb.
func (u *GeoUpdater) install(tmp, kind string) error {
	validate := u.Validate
	if validate == nil {
		validate = func(p string) error {
			r, err := maxminddb.Open(p)
			if err != nil {
				return err
			}
			return r.Close()
		}
	}
	if err := validate(tmp); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("downloaded file is not a valid database: %w", err)
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, filepath.Join(u.Dir, kind+".mmdb")); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}
