package events

const (
	MonitorDown = "uptime.monitor_down"
	MonitorUp   = "uptime.monitor_up"
	// TrafficLow is the down event of a traffic check (monitor type traffic); its recovery only resolves it.
	TrafficLow = "uptime.traffic_low"
)

func init() {
	Register(Type{
		ID: MonitorDown, Name: "Monitor down", Severity: Warning, HostScoped: true,
		Description: "An uptime monitor is down.",
		Fields:      []string{"monitor_id", "monitor_name", "monitor_type", "cause", "started_at", "reminder"},
	})
	Register(Type{
		ID: MonitorUp, Name: "Monitor up again", Severity: Info, HostScoped: true,
		Description: "An uptime monitor is up again after an outage.",
		Fields:      []string{"monitor_id", "monitor_name", "monitor_type", "started_at", "ended_at", "duration"},
	})
	Register(Type{
		ID: TrafficLow, Name: "Traffic low", Severity: Warning, HostScoped: true,
		Description: "A host gets far fewer requests than in the same hour on the previous 7 days (traffic check).",
		Fields:      []string{"monitor_id", "monitor_name", "monitor_type", "cause", "started_at", "reminder"},
	})
}
