package events

// GitSourceFailed: a git source could not be read 3 times in a row (P14 Ruling 24). Key = source ID; resolved by the
// next successful poll.
const GitSourceFailed = "git.source_failed"

func init() {
	Register(Type{
		ID: GitSourceFailed, Name: "Git repository unreachable", Severity: Warning, HostScoped: true,
		Description: "npme could not read the Git repository of a site or app 3 times in a row (network, credentials, host key or a missing branch).",
		Fields:      []string{"source_id", "target_kind", "target_id", "target_name", "repo", "error", "failures"},
	})
}
