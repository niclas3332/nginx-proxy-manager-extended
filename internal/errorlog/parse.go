// Package errorlog parses nginx error log datagrams and classifies their causes.
package errorlog

import (
	"errors"
	"strconv"
	"strings"
	"unicode/utf8"
)

const maxMessage = 300

// Line is one nginx error log datagram (tags npme_err = http, npme_serr = stream).
type Line struct {
	Stream     bool
	Level      string // emerg | alert | crit | error | warn | notice | info
	PID        int
	Conn       int64  // 0 = no "*N"
	Message    string // text before ", client: " (whole text when absent), ≤ 300 bytes, valid UTF-8, no NUL
	ServerPort int    // stream lines: port of "server: <addr>:<port>"; 0 otherwise
}

var errInvalid = errors.New("invalid error log datagram")

var levels = map[string]bool{"emerg": true, "alert": true, "crit": true, "error": true, "warn": true, "notice": true, "info": true}

// ParseDatagram parses "<PRI>Mmm dd hh:mm:ss <tag>: [YYYY/MM/DD HH:MM:SS ][level] PID#TID: [*N ]msg".
// The nginx timestamp is skipped. Only level, PID, connection and the message before
// ", client: " are kept; everything after it (client, request, host, upstream) is ignored.
func ParseDatagram(b []byte) (Line, error) {
	var l Line
	s := string(b)
	if !strings.HasPrefix(s, "<") {
		return l, errInvalid
	}
	i := strings.IndexByte(s, '>')
	if i < 2 || i > 4 {
		return l, errInvalid
	}
	s = s[i+1:]
	// "Mmm dd hh:mm:ss " is 16 bytes, then "<tag>: ".
	if len(s) < 16 || s[15] != ' ' {
		return l, errInvalid
	}
	s = s[16:]
	j := strings.Index(s, ": ")
	if j < 0 {
		return l, errInvalid
	}
	switch s[:j] {
	case "npme_err":
	case "npme_serr":
		l.Stream = true
	default:
		return l, errInvalid
	}
	s = s[j+2:]

	// Optional "YYYY/MM/DD HH:MM:SS ".
	if len(s) >= 20 && isDate(s[:19]) && s[19] == ' ' {
		s = s[20:]
	}
	// "[level] ".
	if !strings.HasPrefix(s, "[") {
		return l, errInvalid
	}
	k := strings.Index(s, "] ")
	if k < 0 || !levels[s[1:k]] {
		return l, errInvalid
	}
	l.Level = s[1:k]
	s = s[k+2:]
	// "PID#TID: ".
	h := strings.IndexByte(s, '#')
	if h < 1 || h > 10 {
		return l, errInvalid
	}
	pid, err := strconv.Atoi(s[:h])
	if err != nil || pid < 0 {
		return l, errInvalid
	}
	l.PID = pid
	c := strings.Index(s, ": ")
	if c < h {
		return l, errInvalid
	}
	s = s[c+2:]
	// Optional "*N ".
	if strings.HasPrefix(s, "*") {
		if sp := strings.IndexByte(s, ' '); sp > 1 && sp <= 20 {
			if n, err := strconv.ParseInt(s[1:sp], 10, 64); err == nil && n > 0 {
				l.Conn = n
				s = s[sp+1:]
			}
		}
	}

	msg, rest, found := strings.Cut(s, ", client: ")
	l.Message = cleanMessage(msg)
	if l.Stream && found {
		// "server: " is written by nginx itself, so it is only read after the client field.
		if _, srv, ok := strings.Cut(rest, ", server: "); ok {
			if end := strings.Index(srv, ", "); end >= 0 {
				srv = srv[:end]
			}
			if p := strings.LastIndexByte(srv, ':'); p >= 0 {
				if n, err := strconv.Atoi(srv[p+1:]); err == nil && n > 0 && n <= 65535 {
					l.ServerPort = n
				}
			}
		}
	}
	return l, nil
}

func isDate(s string) bool { // YYYY/MM/DD HH:MM:SS
	if len(s) != 19 {
		return false
	}
	for i := 0; i < len(s); i++ {
		switch i {
		case 4, 7:
			if s[i] != '/' {
				return false
			}
		case 10:
			if s[i] != ' ' {
				return false
			}
		case 13, 16:
			if s[i] != ':' {
				return false
			}
		default:
			if s[i] < '0' || s[i] > '9' {
				return false
			}
		}
	}
	return true
}

// cleanMessage removes NUL, replaces invalid UTF-8 with "?" and cuts at maxMessage bytes.
func cleanMessage(m string) string {
	if len(m) > maxMessage+utf8.UTFMax {
		m = m[:maxMessage+utf8.UTFMax]
	}
	m = strings.ReplaceAll(m, "\x00", "")
	m = strings.ToValidUTF8(m, "?")
	if len(m) > maxMessage {
		m = m[:maxMessage]
		for len(m) > 0 && !utf8.ValidString(m) {
			m = m[:len(m)-1]
		}
	}
	return m
}
