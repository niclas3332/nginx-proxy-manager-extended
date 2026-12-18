package events

const (
	AppCrashed      = "app.crashed"
	AppCrashLoop    = "app.crash_loop"
	AppMemoryLimit  = "app.memory_limit"
	AppDeployed     = "app.deployed"
	AppDeployFailed = "app.deploy_failed"
)

func init() {
	Register(Type{
		ID: AppCrashed, Name: "App crashed", Severity: Warning, HostScoped: true,
		Description: "An app exited, did not get healthy in time or stayed unhealthy, and is restarted after a delay.",
		Fields:      []string{"app_id", "app_name", "exit_code", "signal", "restarts", "next_restart_in"},
	})
	Register(Type{
		ID: AppCrashLoop, Name: "App crash loop", Severity: Critical, HostScoped: true,
		Description: "An app crashed 5 times within 10 minutes and is not restarted until it is started again.",
		Fields:      []string{"app_id", "app_name", "crashes", "window_minutes"},
	})
	Register(Type{
		ID: AppMemoryLimit, Name: "App memory limit", Severity: Warning, HostScoped: true,
		Description: "An app uses more memory than its warning limit, was restarted at its hard limit, or was stopped to protect the container.",
		Fields:      []string{"app_id", "app_name", "level", "rss_bytes", "limit_bytes"},
	})
	Register(Type{
		ID: AppDeployed, Name: "App deployed", Severity: Info, HostScoped: true,
		Description: "A version of an app was made live (or set as the active version of a stopped app).",
		Fields:      []string{"app_id", "app_name", "version_id", "version_number", "label", "source"},
	})
	Register(Type{
		ID: AppDeployFailed, Name: "App deploy failed", Severity: Warning, HostScoped: true,
		Description: "Extracting, building, starting or switching to a new version of an app failed (stages extract, build, start, health, switch), or a Git build of the production branch failed (stages fetch, prepare, runtime, install, build, package; with build_id, build_number, branch and commit). The message says which version serves traffic now.",
		Fields:      []string{"app_id", "app_name", "version_id", "version_number", "stage", "error", "build_id", "build_number", "branch", "commit"},
	})
}
