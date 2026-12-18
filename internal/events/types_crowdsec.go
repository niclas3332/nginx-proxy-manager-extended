package events

// CrowdSecLAPIUnreachable: syncs with the CrowdSec Local API failed for 5 minutes in a row, or the LAPI rejected the
// bouncer key (P16b Ruling 27). Key "lapi"; resolved by the next successful sync.
const CrowdSecLAPIUnreachable = "crowdsec.lapi_unreachable"

func init() {
	Register(Type{
		ID: CrowdSecLAPIUnreachable, Name: "CrowdSec not reachable", Severity: Warning,
		Description: "npme could not get decisions from the CrowdSec Local API for 5 minutes, or the LAPI rejected the bouncer key. The current blocks stay. Resolved by the next successful sync.",
		Fields:      []string{"lapi_host", "error", "since"},
	})
}
