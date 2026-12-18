package events

// SecurityVulnerabilitiesFound: a scan found new or reopened vulnerabilities in the live version of a site or app
// (P15 Ruling 12). Key = "<kind>:<target id>:<pass start unix ms>"; a fact event without Resolve.
const SecurityVulnerabilitiesFound = "security.vulnerabilities_found"

func init() {
	Register(Type{
		ID: SecurityVulnerabilitiesFound, Name: "New vulnerabilities found", Severity: Warning, HostScoped: true,
		Description: "A scan found new or reopened known vulnerabilities (OSV.dev) in the packages of the live version of a site or app, at or above the minimum severity of the security settings. Severity: critical if one of them is critical, warning if one is high, else info.",
		Fields:      []string{"target_kind", "target_id", "target_name", "count", "highest_severity", "vulns", "fixable"},
	})
}
