package uptime

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"syscall"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

const (
	pingCount    = 3
	pingSpacing  = 500 * time.Millisecond
	pingGrace    = time.Second // wait for missing replies after the last request once one reply arrived
	pingPoll     = 250 * time.Millisecond
	pingTokenLen = 16
)

// ping sends 3 echo requests through an unprivileged ping socket (Ruling 9). Each request carries a random token
// and its send time, so a reply needs no shared state to give its round-trip time.
func ping(ctx context.Context, r *net.Resolver, host string) Outcome {
	if r == nil {
		r = net.DefaultResolver
	}
	addr, err := resolvePingAddr(ctx, r, host)
	if err != nil {
		return failed(classify(err))
	}

	network, listen, proto := "udp4", "0.0.0.0", 1
	var reqType, replyType icmp.Type = ipv4.ICMPTypeEcho, ipv4.ICMPTypeEchoReply
	if addr.Is6() {
		network, listen, proto = "udp6", "::", 58
		reqType, replyType = ipv6.ICMPTypeEchoRequest, ipv6.ICMPTypeEchoReply
	}
	c, err := icmp.ListenPacket(network, listen)
	if err != nil {
		if isPermission(err) {
			return Outcome{Unknown: true, MS: -1, Error: "ICMP not permitted"}
		}
		return failed(classify(err))
	}
	defer func() { _ = c.Close() }()

	token := make([]byte, pingTokenLen)
	_, _ = rand.Read(token)
	dst := &net.UDPAddr{IP: addr.AsSlice(), Zone: addr.Zone()}
	id := os.Getpid() & 0xffff

	start := time.Now()
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = start.Add(10 * time.Second)
	}
	var (
		sent, got int
		lastSent  time.Time
		rttSum    time.Duration
		seen      [pingCount]bool
		buf       = make([]byte, 1500)
	)
	for ctx.Err() == nil && got < pingCount {
		now := time.Now()
		if !now.Before(deadline) {
			break
		}
		if sent < pingCount && !now.Before(start.Add(time.Duration(sent)*pingSpacing)) {
			data := make([]byte, pingTokenLen+8)
			copy(data, token)
			binary.BigEndian.PutUint64(data[pingTokenLen:], uint64(now.UnixNano()))
			msg := icmp.Message{Type: reqType, Body: &icmp.Echo{ID: id, Seq: sent, Data: data}}
			b, err := msg.Marshal(nil)
			if err == nil {
				_, err = c.WriteTo(b, dst)
			}
			if err != nil {
				return failed(classify(err))
			}
			sent++
			lastSent = now
		}
		if sent == pingCount && got > 0 && !now.Before(lastSent.Add(pingGrace)) {
			break
		}

		wake := now.Add(pingPoll)
		if sent < pingCount {
			wake = minTime(wake, start.Add(time.Duration(sent)*pingSpacing))
		}
		_ = c.SetReadDeadline(minTime(wake, deadline))
		n, _, err := c.ReadFrom(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return failed(classify(err))
		}
		reply, err := icmp.ParseMessage(proto, buf[:n])
		if err != nil || reply.Type != replyType {
			continue
		}
		echo, ok := reply.Body.(*icmp.Echo)
		if !ok || len(echo.Data) != pingTokenLen+8 || !bytes.Equal(echo.Data[:pingTokenLen], token) ||
			echo.Seq < 0 || echo.Seq >= pingCount || seen[echo.Seq] {
			continue
		}
		seen[echo.Seq] = true
		got++
		sentAt := time.Unix(0, int64(binary.BigEndian.Uint64(echo.Data[pingTokenLen:])))
		rttSum += max(time.Since(sentAt), 0)
	}
	if got == 0 {
		return failed("no reply")
	}
	return Outcome{OK: true, MS: int(rttSum / time.Duration(got) / time.Millisecond)}
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// resolvePingAddr returns host as an address, preferring IPv4 over IPv6.
func resolvePingAddr(ctx context.Context, r *net.Resolver, host string) (netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return a.Unmap(), nil
	}
	addrs, err := r.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return netip.Addr{}, err
	}
	for _, a := range addrs {
		if a.Unmap().Is4() {
			return a.Unmap(), nil
		}
	}
	if len(addrs) == 0 {
		return netip.Addr{}, &net.DNSError{Err: "no addresses", Name: host, IsNotFound: true}
	}
	return addrs[0], nil
}

// ICMPAvailable reports whether this process may open an unprivileged IPv4 ping socket.
func ICMPAvailable() (ok bool, detail string) {
	c, err := icmp.ListenPacket("udp4", "0.0.0.0")
	if err != nil {
		if isPermission(err) {
			return false, "ICMP not permitted"
		}
		return false, err.Error()
	}
	_ = c.Close()
	return true, ""
}

// isPermission reports whether err means the kernel does not allow ping sockets for this process.
func isPermission(err error) bool {
	return errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EPROTONOSUPPORT)
}
