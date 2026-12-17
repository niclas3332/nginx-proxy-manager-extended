//go:build !linux

package sandbox

// Probe reports no protections outside Linux.
func Probe() Protections { return Protections{AppArmor: "none"} }
