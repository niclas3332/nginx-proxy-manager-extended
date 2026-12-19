package fleet

// Peer is one instance of the fleet as the controller pushes it to every managed instance (PUT /fleet/peers).
// HostKey is the SHA256 fingerprint of the instance's fleet identity; URL is its connect URL
// (https://<admin host>/api/fleet/connect). The list includes the receiving instance itself.
type Peer struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	URL      string `json:"url"`
	HostKey  string `json:"host_key"`
	Priority int    `json:"priority"`
}
