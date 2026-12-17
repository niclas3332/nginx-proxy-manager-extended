package events

func init() {
	Register(Type{
		ID: CertOrderFailed, Name: "Certificate order failed", Severity: Warning, HostScoped: true,
		Description: "Issuing or renewing a certificate failed.",
		Fields:      []string{"certificate_id", "certificate_name", "domains", "error", "failures", "next_attempt_at"},
	})
	Register(Type{
		ID: CertExpiring, Name: "Certificate expiring", Severity: Warning, HostScoped: true,
		Description: "A certificate expires soon.",
		Fields:      []string{"certificate_id", "certificate_name", "domains", "not_after", "days_left"},
	})
	Register(Type{
		ID: LoginNewIP, Name: "Login from a new IP address", Severity: Critical,
		Description: "A user signed in from an IP address not seen before.",
		Fields:      []string{"username", "ip", "method", "user_agent"},
	})
	Register(Type{
		ID: ReleaseAvailable, Name: "New release available", Severity: Info,
		Description: "A newer npme version was released.",
		Fields:      []string{"current_version", "latest_version", "release_url"},
	})
	Register(Type{
		ID: NginxReloadFailed, Name: "nginx reload failed", Severity: Critical, HostScoped: true,
		Description: "nginx could not load a new configuration.",
		Fields:      []string{"action", "stage"},
	})
	Register(Type{
		ID: NotifyTest, Name: "Test notification", Severity: Info, Internal: true,
		Description: "Sent when a channel is tested.",
		Fields:      []string{"channel_name"},
	})
}
