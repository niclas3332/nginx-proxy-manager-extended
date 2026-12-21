package events

const (
	SpikeStarted   = "errors.spike"
	SpikeEnded     = "errors.spike_ended"
	ScannerBlocked = "scanner.blocked"
	// EndpointBroken is raised when a path that worked for real visitors fails for several of them (404, 410, 5xx)
	// without a success in the last hour. Key = <host id>:<the first 16 hex digits of sha256(path)>. Resolved when
	// the path answers 2xx/3xx again or gets no request for 24 hours.
	EndpointBroken = "host.endpoint_broken"
)

func init() {
	Register(Type{
		ID: SpikeStarted, Name: "Error spike", Severity: Warning, HostScoped: true,
		Description: "The share of failed requests (status 500 or higher) of a host rose far above its usual level.",
		Fields:      []string{"host_id", "host_name", "error_rate", "baseline_rate", "errors", "requests", "top_cause", "started_at"},
	})
	Register(Type{
		ID: SpikeEnded, Name: "Error spike ended", Severity: Info, HostScoped: true,
		Description: "The error rate of a host is back to its usual level.",
		Fields:      []string{"host_id", "host_name", "started_at", "ended_at", "duration", "peak_rate", "peak_at"},
	})
	Register(Type{
		ID: ScannerBlocked, Name: "IP addresses blocked", Severity: Info, HostScoped: true,
		Description: "The scanner blocker blocked IP addresses in the last hour.",
		Fields:      []string{"count", "active_blocks", "top_patterns", "period_start", "period_end"},
	})
	Register(Type{
		ID: EndpointBroken, Name: "Endpoint broken", Severity: Warning, HostScoped: true,
		Description: "A path of a host that answered successfully for real visitors now fails (404, 410 or 5xx) for several visitors. Resolved when the path answers again or gets no request for 24 hours.",
		Fields:      []string{"path", "status", "visitors", "since", "last_good_at"},
	})
}
