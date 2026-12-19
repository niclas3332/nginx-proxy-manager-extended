package fleet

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
}

// Types of the lines on the notice channel.
const (
	// NoticeHealth carries a health report.
	NoticeHealth = "health"
	// NoticeChanged names the cached lists (operation IDs) that changed on the instance.
	NoticeChanged = "changed"
)

// Notice is one JSON line on the notice channel (transport.ChanNotice) that a managed instance opens to the
// controller. Lines of an unknown type are ignored.
type Notice struct {
	Type       string   `json:"type"`
	Health     *Health  `json:"health,omitempty"`
	Operations []string `json:"operations,omitempty"`
}
