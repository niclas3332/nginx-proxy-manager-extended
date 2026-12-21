package events

// DomainExpiring is raised while the registration of a registrable domain of a host expires within warn_days
// (settings domains), at most once every 24 hours; critical at 7 days or less. Key = the domain. Resolved when the
// expiry moves out of the window or no host uses the domain any more.
const DomainExpiring = "domain.expiring"

func init() {
	Register(Type{
		ID: DomainExpiring, Name: "Domain registration expiring", Severity: Warning, HostScoped: true,
		Description: "The registration of a domain that your hosts use expires soon (read from the registry through RDAP). Resolved when the domain is renewed or no host uses it.",
		Fields:      []string{"domain", "days", "expires_at"},
	})
}
