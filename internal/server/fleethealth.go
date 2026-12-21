package server

import (
	"context"
	"log/slog"
	"math"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/certs"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/dnscheck"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/nginx"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/uptime"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/version"
)

const (
	// fleetHealthCacheTTL bounds how often the certificate scan and the incident count run: the member reads the
	// health every 5 s to send changes.
	fleetHealthCacheTTL = 30 * time.Second
	// fleetCertWindow: certificates that expire within this window count as expiring (spec §8.3).
	fleetCertWindow = 14 * 24 * time.Hour
	// fleetFreeUnknown is reported when the free space of the data folder was never readable. It must not be 0:
	// the controller raises a low-disk problem below 1 GiB.
	fleetFreeUnknown = math.MaxUint64
	// maxOpenIncidents is the largest page of the uptime incident list (the count stops there).
	maxOpenIncidents = 500
)

// fleetHealthSource builds the health report a managed instance sends to its controller. Report is safe for
// concurrent use.
type fleetHealthSource struct {
	dataDir string
	apps    bool
	ctl     *nginx.Controller // nil with NPME_NGINX=off
	certs   *certs.Service
	uptime  *uptime.Service
	now     func() time.Time
	log     *slog.Logger
	statfs  func(path string) (uint64, error)
	// lan returns the LAN addresses of this instance (nil: none reported).
	lan func(ctx context.Context) []string

	mu        sync.Mutex
	cachedAt  time.Time
	expiring  int
	incidents int
	lanAddrs  []string
	free      uint64
	haveFree  bool
	freeWarn  bool // the unreadable free space was logged (once until it is readable again)
}

func newFleetHealth(dataDir string, apps bool, ctl *nginx.Controller, certsSvc *certs.Service, up *uptime.Service,
	now func() time.Time, log *slog.Logger) *fleetHealthSource {
	return &fleetHealthSource{dataDir: dataDir, apps: apps, ctl: ctl, certs: certsSvc, uptime: up, now: now, log: log,
		statfs: dataFree}
}

// withLAN makes the report carry the LAN addresses of this instance (the stored setting, then its interfaces).
func (h *fleetHealthSource) withLAN(kv dnscheck.KV) *fleetHealthSource {
	h.lan = func(ctx context.Context) []string {
		list, err := dnscheck.LANAddrs(ctx, kv, dnscheck.SystemLAN)
		if err != nil {
			return nil
		}
		out := make([]string, len(list))
		for i, a := range list {
			out[i] = a.Addr
		}
		return out
	}
	return h
}

// Report is MemberOptions.Health.
func (h *fleetHealthSource) Report(ctx context.Context) fleet.Health {
	out := fleet.Health{Version: version.Version, AppsMode: h.apps, NginxRunning: true}
	if h.ctl != nil && h.ctl.Supervisor != nil {
		st := h.ctl.Supervisor.Status()
		out.NginxRunning, out.LastReloadError = st.Running, st.LastReloadError
	} // NPME_NGINX=off (tests, OpenAPI export): nginx is not supposed to run, so it is not reported as down

	h.mu.Lock()
	defer h.mu.Unlock()
	if free, err := h.statfs(h.dataDir); err == nil {
		h.free, h.haveFree, h.freeWarn = free, true, false
	} else if !h.freeWarn {
		h.freeWarn = true
		h.log.Warn("fleet health: cannot read the free space of the data folder", "error", err)
	}
	out.DataFreeBytes = fleetFreeUnknown
	if h.haveFree {
		out.DataFreeBytes = h.free // the last value read when the folder is unreadable now
	}

	now := h.now()
	if h.cachedAt.IsZero() || now.Sub(h.cachedAt) >= fleetHealthCacheTTL || now.Before(h.cachedAt) {
		h.cachedAt = now
		// a failed read keeps the last count
		if n, err := h.countExpiring(ctx, now); err == nil {
			h.expiring = n
		} else if ctx.Err() == nil {
			h.log.Warn("fleet health: list certificates", "error", err)
		}
		if n, err := h.countIncidents(ctx); err == nil {
			h.incidents = n
		} else if ctx.Err() == nil {
			h.log.Warn("fleet health: list open uptime incidents", "error", err)
		}
		if h.lan != nil {
			h.lanAddrs = h.lan(ctx)
		}
		if ctx.Err() != nil {
			h.cachedAt = time.Time{} // cut off by the caller: read again next time
		}
	}
	out.CertsExpiring14d, out.OpenIncidents = h.expiring, h.incidents
	out.LANAddrs = slices.Clone(h.lanAddrs)
	return out
}

// countExpiring counts the certificates with a PEM chain that expire within fleetCertWindow (expired ones too),
// like the cert.expiring check.
func (h *fleetHealthSource) countExpiring(ctx context.Context, now time.Time) (int, error) {
	if h.certs == nil {
		return 0, nil
	}
	list, err := h.certs.ListCertificates(ctx)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, c := range list {
		if c.Ready() && !c.NotAfter.IsZero() && c.NotAfter.Sub(now) <= fleetCertWindow {
			n++
		}
	}
	return n, nil
}

func (h *fleetHealthSource) countIncidents(ctx context.Context) (int, error) {
	if h.uptime == nil {
		return 0, nil
	}
	list, err := h.uptime.Incidents(ctx, uptime.IncidentFilter{OpenOnly: true, Limit: maxOpenIncidents})
	if err != nil {
		return 0, err
	}
	return len(list), nil
}

// dataFree returns the bytes available to an unprivileged process on the file system of path.
func dataFree(path string) (uint64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, err
	}
	return uint64(st.Bavail) * uint64(st.Bsize), nil
}
