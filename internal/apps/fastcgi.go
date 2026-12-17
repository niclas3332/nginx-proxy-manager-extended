package apps

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// FastCGI record types and the responder role (FastCGI 1.0 specification).
const (
	fcgiBeginRequest = 1
	fcgiEndRequest   = 3
	fcgiParams       = 4
	fcgiStdin        = 5
	fcgiStdout       = 6
	fcgiResponder    = 1

	fcgiPingPath  = "/__npme_ping" // ping.path of the php-fpm pool (Ruling 22)
	fcgiMaxOutput = 4 << 10        // STDOUT
	fcgiMaxRead   = 64 << 10       // all records together (STDERR included)
)

// fcgiPing sends one FastCGI request GET /__npme_ping to addr (request id 1, no keep-alive) and checks that the
// answer has no status other than 200 and the body "pong". It reads STDOUT until END_REQUEST, at most 4 KiB (all
// records together at most 64 KiB).
// SERVER_PROTOCOL and REQUEST_URI are needed by Go's net/http/fcgi (cgi.RequestFromMap); php-fpm ignores them.
func fcgiPing(ctx context.Context, addr string) error {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("fastcgi ping: %w", err)
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()

	err = fcgiExchange(conn)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return fmt.Errorf("fastcgi ping: %w", ctxErr)
	}
	if err != nil {
		return fmt.Errorf("fastcgi ping: %w", err)
	}
	return nil
}

func fcgiExchange(conn net.Conn) error {
	var params bytes.Buffer
	for _, p := range [][2]string{
		{"SCRIPT_NAME", fcgiPingPath},
		{"SCRIPT_FILENAME", fcgiPingPath},
		{"REQUEST_URI", fcgiPingPath},
		{"REQUEST_METHOD", "GET"},
		{"SERVER_PROTOCOL", "HTTP/1.1"},
	} {
		fcgiPair(&params, p[0], p[1])
	}
	var req bytes.Buffer
	fcgiRecord(&req, fcgiBeginRequest, []byte{0, fcgiResponder, 0, 0, 0, 0, 0, 0}) // flags 0: close after the request
	fcgiRecord(&req, fcgiParams, params.Bytes())
	fcgiRecord(&req, fcgiParams, nil)
	fcgiRecord(&req, fcgiStdin, nil)
	if _, err := conn.Write(req.Bytes()); err != nil {
		return err
	}

	r := bufio.NewReader(conn)
	var out []byte
	read := 0
	for {
		var h [8]byte
		if _, err := io.ReadFull(r, h[:]); err != nil {
			return fmt.Errorf("read: %w", err)
		}
		if h[0] != 1 {
			return errors.New("not a FastCGI answer")
		}
		typ, id := h[1], binary.BigEndian.Uint16(h[2:4])
		n, pad := int(binary.BigEndian.Uint16(h[4:6])), int(h[6])
		if read += 8 + n + pad; read > fcgiMaxRead {
			return errors.New("answer larger than 64 KiB")
		}
		body := make([]byte, n+pad)
		if _, err := io.ReadFull(r, body); err != nil {
			return fmt.Errorf("read: %w", err)
		}
		body = body[:n]
		if id != 1 {
			continue
		}
		switch typ {
		case fcgiStdout:
			if len(out)+n > fcgiMaxOutput {
				return errors.New("answer larger than 4 KiB")
			}
			out = append(out, body...)
		case fcgiEndRequest:
			if n >= 5 && body[4] != 0 {
				return fmt.Errorf("request not completed (protocol status %d)", body[4])
			}
			return checkPong(out)
		}
	}
}

// checkPong checks a CGI answer: headers, an empty line, the body "pong"; a Status header must be 200.
func checkPong(out []byte) error {
	head, body, ok := bytes.Cut(out, []byte("\r\n\r\n"))
	if !ok {
		if head, body, ok = bytes.Cut(out, []byte("\n\n")); !ok {
			return errors.New("answer without CGI headers")
		}
	}
	for line := range strings.SplitSeq(string(head), "\n") {
		name, value, _ := strings.Cut(strings.TrimSpace(line), ":")
		if strings.EqualFold(name, "Status") && !strings.HasPrefix(strings.TrimSpace(value), "200") {
			return fmt.Errorf("status %.40s", strings.TrimSpace(value))
		}
	}
	if string(bytes.TrimSpace(body)) != "pong" {
		return errors.New("the ping did not answer pong")
	}
	return nil
}

func fcgiRecord(b *bytes.Buffer, typ byte, content []byte) {
	h := [8]byte{1, typ, 0, 1} // version 1, type, request id 1
	binary.BigEndian.PutUint16(h[4:6], uint16(len(content)))
	b.Write(h[:])
	b.Write(content)
}

func fcgiPair(b *bytes.Buffer, name, value string) {
	for _, s := range []string{name, value} {
		if len(s) < 128 {
			b.WriteByte(byte(len(s)))
		} else {
			var l [4]byte
			binary.BigEndian.PutUint32(l[:], uint32(len(s))|1<<31)
			b.Write(l[:])
		}
	}
	b.WriteString(name)
	b.WriteString(value)
}
