package auth

import (
	"context"
	"net/netip"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

// IPKey returns the key of a client address: IPv4 addresses (also IPv4-mapped IPv6) as they are, IPv6
// addresses as their /64 prefix, so rotating addresses inside one network count as one client. An address
// that does not parse is returned as it is.
func IPKey(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	addr = addr.Unmap().WithZone("")
	if addr.Is4() {
		return addr.String()
	}
	return netip.PrefixFrom(addr, 64).Masked().String()
}

// LoginIPs remembers from which networks each user logged in.
type LoginIPs struct {
	s   *store.Store
	now func() time.Time
}

func NewLoginIPs(s *store.Store, now func() time.Time) *LoginIPs {
	return &LoginIPs{s: s, now: now}
}

// Seen records a successful login. isNew: the key was unknown for the user; first: the user had no key before.
func (l *LoginIPs) Seen(ctx context.Context, userID, ip string) (isNew, first bool, err error) {
	key := IPKey(ip)
	now := l.now().UTC().UnixMilli()
	res, err := l.s.DB.ExecContext(ctx, l.s.Rebind("UPDATE login_ips SET last_seen_at = ? WHERE user_id = ? AND ip_key = ?"),
		now, userID, key)
	if err != nil {
		return false, false, err
	}
	if n, err := res.RowsAffected(); err != nil || n > 0 {
		return false, false, err
	}
	var known int
	if err := l.s.DB.QueryRowContext(ctx, l.s.Rebind("SELECT COUNT(*) FROM login_ips WHERE user_id = ?"), userID).Scan(&known); err != nil {
		return false, false, err
	}
	res, err = l.s.DB.ExecContext(ctx, l.s.Rebind(
		"INSERT INTO login_ips (user_id, ip_key, first_seen_at, last_seen_at) VALUES (?, ?, ?, ?) ON CONFLICT (user_id, ip_key) DO NOTHING"),
		userID, key, now, now)
	if err != nil {
		return false, false, err
	}
	n, err := res.RowsAffected()
	if err != nil || n == 0 { // a parallel login inserted the key first
		return false, false, err
	}
	return true, known == 0, nil
}

// Prune deletes keys that were last seen before the given time and returns how many it deleted.
func (l *LoginIPs) Prune(ctx context.Context, before time.Time) (int64, error) {
	res, err := l.s.DB.ExecContext(ctx, l.s.Rebind("DELETE FROM login_ips WHERE last_seen_at < ?"), before.UTC().UnixMilli())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
