package events

const (
	SpikeStarted   = "errors.spike"
	SpikeEnded     = "errors.spike_ended"
	ScannerBlocked = "scanner.blocked"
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
}
