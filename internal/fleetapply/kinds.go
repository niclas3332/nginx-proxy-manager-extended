// Package fleetapply holds the names the fleet's shared objects have in common. It imports nothing from npme, so
// the certificate, proxy and fleet packages can all use it.
package fleetapply

// Kinds of shared objects besides notification channels (fleet_shares.kind, fleet_copies.kind).
const (
	KindCertificate   = "certificate"
	KindDNSCredential = "dns_credential"
	KindAccessList    = "access_list"
	// KindAllowList is the scanner allow list of the controller (one object, ID "allow_list"; no fleet_copies row).
	KindAllowList = "allow_list"
	// KindRules are the scanner blocking rules of the controller (one object, ID "rules"; no fleet_copies row).
	KindRules = "rules"
	// KindFleetBlocks are the fleet blocks of the controller (share choice: one object, ID "fleet_blocks"; the copies
	// are items of kind fleet_block, one per block).
	KindFleetBlocks = "fleet_blocks"
)
