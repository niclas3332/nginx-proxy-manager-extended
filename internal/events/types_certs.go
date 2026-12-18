package events

// DNSCredentialInvalid is raised when a real test of a DNS credential (manual, background or a certificate order)
// failed in the DNS provider. Key = credential ID; resolved by the next successful test.
const DNSCredentialInvalid = "dns_credential.invalid"

func init() {
	Register(Type{
		ID: DNSCredentialInvalid, Name: "DNS credential invalid", Severity: Warning, HostScoped: true,
		Description: "Creating a test record with a DNS credential failed; the certificates that use it will fail to renew. Resolved by the next successful test.",
		Fields:      []string{"credential_id", "credential_name", "provider", "error", "domain", "certificates"},
	})
}
