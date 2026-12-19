package transport

import (
	"context"
	"errors"
	"net"
	"net/http"

	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"
)

// AuthFunc decides whether a client key may connect and with which role.
type AuthFunc func(key ssh.PublicKey) (role string, ok bool)

// errUnknownKey is returned to the SSH layer for a key AuthFunc refuses.
var errUnknownKey = errors.New("fleet: unknown key")

type remoteKeyExtra struct{}

// Accept upgrades the request to a WebSocket and runs the SSH server
// handshake with the host key. Only public-key auth is offered; auth decides
// about the key and its role. It returns the connection and the role.
func Accept(w http.ResponseWriter, r *http.Request, host ssh.Signer, auth AuthFunc) (*Conn, string, error) {
	// Fleet peers are not browsers and send no Origin, so the origin check is off.
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return nil, "", err
	}
	nc := newWSConn(ws)

	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			role, ok := auth(key)
			if !ok {
				return nil, errUnknownKey
			}
			return &ssh.Permissions{
				Extensions: map[string]string{"role": role},
				ExtraData:  map[any]any{remoteKeyExtra{}: key},
			}, nil
		},
		ServerVersion: "SSH-2.0-npme",
	}
	cfg.AddHostKey(host)

	// The request context ends when the handler returns; the handshake must not
	// depend on it, so it is bounded by handshakeTimeout only.
	var srv *ssh.ServerConn
	sc, chans, reqs, err := handshake(context.Background(), nc, func(conn net.Conn) (ssh.Conn, <-chan ssh.NewChannel, <-chan *ssh.Request, error) {
		s, chans, reqs, err := ssh.NewServerConn(conn, cfg)
		srv = s
		return s, chans, reqs, err
	})
	if err != nil {
		return nil, "", err
	}
	if srv.Permissions == nil {
		_ = sc.Close()
		return nil, "", errUnknownKey
	}
	key, _ := srv.Permissions.ExtraData[remoteKeyExtra{}].(ssh.PublicKey)
	return newConn(sc, chans, reqs, key), srv.Permissions.Extensions["role"], nil
}
