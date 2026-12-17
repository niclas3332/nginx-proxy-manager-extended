package events

const (
	SiteDeployed     = "site.deployed"
	SiteDeployFailed = "site.deploy_failed"
)

func init() {
	Register(Type{
		ID: SiteDeployed, Name: "Site deployed", Severity: Info, HostScoped: true,
		Description: "A new version of a static site was stored (and made live, if requested).",
		Fields:      []string{"site_id", "site_name", "version_id", "version_number", "label", "source", "source_ref", "activated", "files", "size_bytes"},
	})
	Register(Type{
		ID: SiteDeployFailed, Name: "Site deploy failed", Severity: Warning, HostScoped: true,
		Description: "An automatic deploy of a static site (for example from a GitHub release) failed.",
		Fields:      []string{"site_id", "site_name", "source", "source_ref", "stage", "error"},
	})
}
