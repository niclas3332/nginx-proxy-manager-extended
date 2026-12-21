package dnscheck

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

// Where a host must be reachable from, so where its domains must point.
const (
	// ExpectPublic: everyone may reach the host; its domains point to a public address of the instance.
	ExpectPublic = "public"
	// ExpectLAN: only private networks may reach the host (network mode local or vpn, or custom networks whose ranges
	// are all private); its domains point to a LAN address of the instance.
	ExpectLAN = "lan"
)

// LANKey is kv hosts.lan_addresses (store.LANAddressesKey): the LAN addresses set for this instance
// (update-lan-address-settings). When set they replace the addresses npme detects on its interfaces. They belong to
// the machine: never in a backup or the YAML export, a restore keeps the live value.
const LANKey = store.LANAddressesKey

// MaxLANAddrs is the most stored LAN addresses.
const MaxLANAddrs = 10

// Sources of a LAN address.
const (
	LANSetting   = "setting"
	LANInterface = "interface"
)

// LANAddr is one LAN address of the instance with where npme knows it from.
type LANAddr struct {
	Addr, Source string
}

// localPrefixes are the ranges that are not public (dnscheck.Public): private, ULA, CGNAT, loopback, link-local.
var localPrefixes = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("::1/128"),
}

// localPrefix reports whether every address of p is a private, ULA, CGNAT, loopback or link-local address.
func localPrefix(p netip.Prefix) bool {
	p = p.Masked()
	if p.Addr().Is4In6() {
		p = netip.PrefixFrom(p.Addr().Unmap(), max(p.Bits()-96, 0))
	}
	for _, q := range localPrefixes {
		if q.Addr().Is4() == p.Addr().Is4() && p.Bits() >= q.Bits() && q.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

// LocalOnly reports whether the CIDRs a host admits are all private (LAN, ULA, CGNAT, loopback, link-local): such a
// host is reached only from private networks. A CIDR that does not parse counts as public; an empty list is false.
func LocalOnly(cidrs []string) bool {
	if len(cidrs) == 0 {
		return false
	}
	for _, s := range cidrs {
		s = strings.TrimSpace(s)
		p, err := netip.ParsePrefix(s)
		if err != nil {
			a, aerr := netip.ParseAddr(s)
			if aerr != nil {
				return false
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		if !localPrefix(p) {
			return false
		}
	}
	return true
}

// lanCandidate reports whether a is a LAN address of an interface: unicast, not public, not loopback, not link-local.
func lanCandidate(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsValid() && a.IsGlobalUnicast() && !a.IsLinkLocalUnicast() && !Public(a)
}

// Iface is one network interface as LANFromInterfaces reads it.
type Iface struct {
	Name     string
	Up       bool
	Loopback bool
	Addrs    []netip.Addr
}

// dockerBridge are the ranges Docker gives its bridge networks by default (inside a container on such a network the
// interface address is no address of the LAN).
var dockerBridge = netip.MustParsePrefix("172.16.0.0/12")

// skippedIface reports whether an interface belongs to Docker or a virtual bridge (docker0, br-<id>, veth…).
func skippedIface(name string) bool {
	for _, p := range []string{"docker", "br-", "veth", "virbr", "cni", "flannel", "cali"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// LANFromInterfaces returns the LAN addresses of ifaces: the private (also ULA and CGNAT) unicast addresses of every
// interface that is up, no loopback and not Docker's own (docker*, br-*, veth*, …), canonical and distinct, IPv4
// first. container: npme runs in a container; then 172.16.0.0/12 is Docker's bridge range and left out (a container
// on a bridge network has no LAN address of its own; one on macvlan/ipvlan or the host network has).
func LANFromInterfaces(ifaces []Iface, container bool) []string {
	var out []netip.Addr
	for _, i := range ifaces {
		if !i.Up || i.Loopback || skippedIface(i.Name) {
			continue
		}
		for _, a := range i.Addrs {
			a = a.WithZone("").Unmap()
			if !lanCandidate(a) || container && dockerBridge.Contains(a) {
				continue
			}
			out = append(out, a)
		}
	}
	slices.SortFunc(out, func(a, b netip.Addr) int {
		if a.Is4() != b.Is4() {
			if a.Is4() {
				return -1
			}
			return 1
		}
		return a.Compare(b)
	})
	out = slices.Compact(out)
	s := make([]string, len(out))
	for i, a := range out {
		s[i] = a.String()
	}
	return s
}

// inContainer reports whether npme runs in a container (Docker's /.dockerenv or Podman's /run/.containerenv).
func inContainer() bool {
	for _, p := range []string{"/.dockerenv", "/run/.containerenv"} {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	return false
}

var sysLAN struct {
	mu   sync.Mutex
	at   time.Time
	list []string
}

// SystemLAN returns the LAN addresses of this machine's interfaces (LANFromInterfaces), read at most every 30 s.
func SystemLAN() []string {
	sysLAN.mu.Lock()
	defer sysLAN.mu.Unlock()
	if !sysLAN.at.IsZero() && time.Since(sysLAN.at) < 30*time.Second {
		return slices.Clone(sysLAN.list)
	}
	list, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var ifaces []Iface
	for _, i := range list {
		addrs, err := i.Addrs()
		if err != nil {
			continue
		}
		f := Iface{Name: i.Name, Up: i.Flags&net.FlagUp != 0, Loopback: i.Flags&net.FlagLoopback != 0}
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				if ad, ok := netip.AddrFromSlice(n.IP); ok {
					f.Addrs = append(f.Addrs, ad)
				}
			}
		}
		ifaces = append(ifaces, f)
	}
	sysLAN.list, sysLAN.at = LANFromInterfaces(ifaces, inContainer()), time.Now()
	return slices.Clone(sysLAN.list)
}

// KV reads a key (store.Store).
type KV interface {
	KVGet(ctx context.Context, key string) (string, bool, error)
}

// LANDoc is the stored value of LANKey.
type LANDoc struct {
	Addrs []string `json:"lan_addresses"`
}

// ParseLAN checks one LAN address of the setting and returns it canonical: a unicast IPv4 or IPv6 address without a
// zone, not loopback, link-local, multicast or unspecified.
func ParseLAN(s string) (string, error) {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil || a.Zone() != "" {
		return "", errors.New("not an IP address")
	}
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsLinkLocalUnicast() {
		return "", errors.New("not a unicast address of a network (loopback, link-local, multicast and unspecified addresses are refused)")
	}
	return a.String(), nil
}

// StoredLAN returns the stored LAN addresses (an unreadable value is empty).
func StoredLAN(ctx context.Context, kv KV) ([]string, error) {
	if kv == nil {
		return nil, nil
	}
	raw, ok, err := kv.KVGet(ctx, LANKey)
	if err != nil || !ok {
		return nil, err
	}
	var doc LANDoc
	if json.Unmarshal([]byte(raw), &doc) != nil {
		return nil, nil
	}
	var out []string
	for _, s := range doc.Addrs {
		if a, err := ParseLAN(s); err == nil && !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return out, nil
}

// LANAddrs returns the LAN addresses of this instance: the stored ones when the setting has any (they replace the
// detection, so a wrongly detected address can be fixed), else those of its interfaces (interfaces() = SystemLAN in
// production), distinct.
func LANAddrs(ctx context.Context, kv KV, interfaces func() []string) ([]LANAddr, error) {
	stored, err := StoredLAN(ctx, kv)
	if err != nil {
		return nil, err
	}
	var out []LANAddr
	seen := map[string]bool{}
	for _, a := range stored {
		seen[a] = true
		out = append(out, LANAddr{Addr: a, Source: LANSetting})
	}
	if len(out) == 0 && interfaces != nil {
		for _, a := range interfaces() {
			if !seen[a] {
				seen[a] = true
				out = append(out, LANAddr{Addr: a, Source: LANInterface})
			}
		}
	}
	return out, nil
}

// FirstLAN returns the address a local-only host's records point to by default: the first IPv4 address of list,
// else the first one ("" for none).
func FirstLAN(list []LANAddr) string {
	for _, a := range list {
		if !strings.Contains(a.Addr, ":") {
			return a.Addr
		}
	}
	if len(list) > 0 {
		return list[0].Addr
	}
	return ""
}
