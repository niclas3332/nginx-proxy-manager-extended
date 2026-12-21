package fleet

import (
	"bytes"
	"encoding/json"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/scanner"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/uptime"
)

// Health is the report a managed instance sends to the controller over its notice channel every 30 s and on
// change (§8.3). The controller keeps the last one in memory.
type Health struct {
	Version          string `json:"version"`
	NginxRunning     bool   `json:"nginx_running"`
	LastReloadError  string `json:"last_reload_error"`
	DataFreeBytes    uint64 `json:"data_free_bytes"`
	CertsExpiring14d int    `json:"certs_expiring_14d"`
	OpenIncidents    int    `json:"open_incidents"`
	AppsMode         bool   `json:"apps_mode"`
	// ControllerAddr is the controller's address as this instance saw it at the last connect (kv
	// fleet.controller_addr); empty when unknown.
	ControllerAddr string `json:"controller_addr,omitempty"`
	// LANAddrs are the LAN addresses of the instance (its lan_addresses setting when set, else the private addresses of its
	// network interfaces): where the domains of its hosts only private networks may reach point.
	LANAddrs []string `json:"lan_addrs,omitempty"`
	// Preset is the rights preset this instance gives the controller (its fleet token); empty from an older npme. The
	// controller's live cache keeps answers apart per preset.
	Preset string `json:"preset,omitempty"`
}

// Equal reports whether two reports are the same (what the controller would get).
func (h Health) Equal(o Health) bool {
	a, errA := json.Marshal(h)
	b, errB := json.Marshal(o)
	return errA == nil && errB == nil && bytes.Equal(a, b)
}

// Types of the lines on the notice channel.
const (
	// NoticeHealth carries a health report.
	NoticeHealth = "health"
	// NoticeChanged names the cached lists (operation IDs) that changed on the instance.
	NoticeChanged = "changed"
	// NoticeProbeResults carries results of the checks the instance runs for the controller's monitors.
	NoticeProbeResults = "probe_results"
	// NoticeBlocks carries automatic blocks of the instance; the controller makes fleet blocks of them (Ruling R3).
	NoticeBlocks = "blocks"
	// NoticeSweep carries the host sweep reports of the instance; the controller counts them together (union host
	// sweep).
	NoticeSweep = "host_sweep"
)

// Notice is one JSON line on the notice channel (transport.ChanNotice) that a managed instance opens to the
// controller. Lines of an unknown type are ignored.
type Notice struct {
	Type       string   `json:"type"`
	Health     *Health  `json:"health,omitempty"`
	Operations []string `json:"operations,omitempty"`
	// Results of NoticeProbeResults (at most 100; a line stays within 64 KiB).
	Results []uptime.RemoteResult `json:"results,omitempty"`
	// Blocks of NoticeBlocks (at most 100; a line stays within 64 KiB).
	Blocks []scanner.BlockReport `json:"blocks,omitempty"`
	// Sweep of NoticeSweep (a line stays within 64 KiB).
	Sweep []scanner.SweepReport `json:"sweep,omitempty"`
}
