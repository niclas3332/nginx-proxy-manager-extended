package events

const (
	FleetInstanceOffline   = "fleet.instance_offline"
	FleetInstanceUnhealthy = "fleet.instance_unhealthy"
	FleetControllerOffline = "fleet.controller_offline"
	FleetPeerOffline       = "fleet.peer_offline"
)

func init() {
	Register(Type{
		ID: FleetInstanceOffline, Name: "Fleet instance offline", Severity: Critical,
		Description: "The controller has not been connected to a managed instance for longer than the offline delay. Sent by the controller; not sent when every instance dropped at the same time (then the controller lost its own connection).",
		Fields:      []string{"instance", "since"},
	})
	Register(Type{
		ID: FleetInstanceUnhealthy, Name: "Fleet instance problem", Severity: Warning,
		Description: "The health report of a managed instance shows a problem: nginx is not running (check nginx_down), the last nginx reload failed (reload_failed) or the data disk has less than 1 GiB free (disk_low).",
		Fields:      []string{"instance", "check", "detail"},
	})
	Register(Type{
		ID: FleetControllerOffline, Name: "Fleet controller offline", Severity: Critical,
		Description: "No managed instance has seen the controller for longer than the offline delay. Sent by one managed instance only.",
		Fields:      []string{"controller", "since"},
	})
	Register(Type{
		ID: FleetPeerOffline, Name: "Fleet peer offline", Severity: Critical,
		Description: "While the controller is offline, a managed instance reports another managed instance it cannot reach any more.",
		Fields:      []string{"instance", "since"},
	})
}
