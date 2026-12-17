package notify

import (
	"bufio"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
)

type fakeSMTP struct {
	addr string
	mu   sync.Mutex
	rcpt []string
	data string
}

// startFakeSMTP answers a minimal SMTP dialogue on 127.0.0.1; rcptReply replaces the answer to RCPT TO.
func startFakeSMTP(t *testing.T, rcptReply string) *fakeSMTP {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	f := &fakeSMTP{addr: ln.Addr().String()}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(c, rcptReply)
		}
	}()
	return f
}

func (f *fakeSMTP) serve(c net.Conn, rcptReply string) {
	defer c.Close()
	r := bufio.NewReader(c)
	w := func(s string) { c.Write([]byte(s + "\r\n")) }
	w("220 fake ESMTP")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		switch up := strings.ToUpper(line); {
		case strings.HasPrefix(up, "EHLO"):
			w("250-fake")
			w("250 8BITMIME")
		case strings.HasPrefix(up, "MAIL"):
			w("250 ok")
		case strings.HasPrefix(up, "RCPT"):
			f.mu.Lock()
			f.rcpt = append(f.rcpt, line)
			f.mu.Unlock()
			if rcptReply != "" {
				w(rcptReply)
			} else {
				w("250 ok")
			}
		case up == "DATA":
			w("354 go ahead")
			var sb strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				sb.WriteString(l)
			}
			f.mu.Lock()
			f.data = sb.String()
			f.mu.Unlock()
			w("250 queued")
		case up == "QUIT":
			w("221 bye")
			return
		default:
			w("250 ok")
		}
	}
}

func smtpChannel(addr string) Channel {
	host, port, _ := net.SplitHostPort(addr)
	if _, err := strconv.Atoi(port); err != nil {
		panic(err)
	}
	return Channel{Type: "smtp", Config: map[string]string{
		"host": host, "port": port, "security": "none",
		"from": "npme@example.test", "to": "admin@example.test, ops@example.test",
	}, Secrets: map[string]string{}}
}

func TestSMTPChannel(t *testing.T) {
	m := testMessage("warning")
	m.Title = "Zertifikat für Shop fehlgeschlagen"

	t.Run("delivers to every recipient", func(t *testing.T) {
		f := startFakeSMTP(t, "")
		if err := send(t, smtpChannel(f.addr), m); err != nil {
			t.Fatal(err)
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if len(f.rcpt) != 2 || !strings.Contains(f.rcpt[0], "admin@example.test") || !strings.Contains(f.rcpt[1], "ops@example.test") {
			t.Fatalf("rcpt = %v", f.rcpt)
		}
		if !strings.Contains(f.data, "Subject: =?UTF-8?") {
			t.Fatalf("subject not encoded:\n%s", f.data)
		}
		if !strings.Contains(f.data, "Order failed") || !strings.Contains(f.data, "Hosts: Shop") {
			t.Fatalf("body missing:\n%s", f.data)
		}
	})

	t.Run("plain subject", func(t *testing.T) {
		f := startFakeSMTP(t, "")
		m := m
		m.Title = "Certificate failed"
		if err := send(t, smtpChannel(f.addr), m); err != nil {
			t.Fatal(err)
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if !strings.Contains(f.data, "Subject: [npme] Certificate failed") {
			t.Fatalf("data:\n%s", f.data)
		}
	})

	t.Run("5xx is permanent", func(t *testing.T) {
		f := startFakeSMTP(t, "550 no such user")
		err := send(t, smtpChannel(f.addr), m)
		wantSendError(t, err, "550", true)
	})

	t.Run("4xx is retried", func(t *testing.T) {
		f := startFakeSMTP(t, "451 try later")
		err := send(t, smtpChannel(f.addr), m)
		wantSendError(t, err, "451", false)
	})

	t.Run("connection refused", func(t *testing.T) {
		ln, _ := net.Listen("tcp", "127.0.0.1:0")
		addr := ln.Addr().String()
		ln.Close()
		wantSendError(t, send(t, smtpChannel(addr), m), "connection failed", false)
	})
}
