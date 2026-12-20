// Package fleetapply holds the names the fleet's shared objects have in common. It imports nothing from npme, so
// the certificate, proxy and fleet packages can all use it.
package fleetapply

// Kinds of shared objects besides notification channels (fleet_shares.kind, fleet_copies.kind).
const (
	KindCertificate   = "certificate"
	KindDNSCredential = "dns_credential"
	KindAccessList    = "access_list"
)
