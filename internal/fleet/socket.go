package fleet

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/auth"
	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/transport"
)

const maxPairBody = 16 << 10

// PairRequest is the body of POST /api/fleet/pair.
type PairRequest struct {
	Secret         string `json:"secret"`
	ControllerName string `json:"controller_name"`
	ControllerKey  string `json:"controller_key"`
}

// PairResponse is the answer of a successful pairing.
type PairResponse struct {
	InstanceName string `json:"instance_name"`
	Version      string `json:"version"`
	HostKeyFP    string `json:"host_key_fp"`
}

// MemberHooks is implemented by the member side of the fleet (a managed instance).
type MemberHooks interface {
	// AuthKey must be free of side effects: ssh calls it twice per login attempt.
	AuthKey(ssh.PublicKey) (role string, ok bool)
	ServeController(*transport.Conn)
	ServePeer(*transport.Conn)
}

// SocketOptions configures the fleet socket handler.
type SocketOptions struct {
	Repo     *fleetstore.Repo
	Identity ssh.Signer
	Limiter  *auth.LoginLimiter // pairing attempts (the strict login limit); connects have their own looser limit
	Now      func() time.Time
	Log      *slog.Logger
	// Pair runs after the pairing secret was consumed. Its ctx carries the consumed Pairing (PairingFrom) and
	// the client address (WithAuditIP).
	Pair   func(ctx context.Context, req PairRequest) (PairResponse, error)
	Member MemberHooks
	// OnControllerAddr is called after a controller connection stored a new controller address (kv
	// fleet.controller_addr); the server adds it to the automatic fleet addresses. nil = none. It must not block.
	OnControllerAddr func(addr string)
	// OnPeerAddr gets the key fingerprint and the client address of every accepted peer connection
	// (Member.PeerAddrSeen: the peer addresses join the automatic fleet addresses). nil = none. It must not block.
	OnPeerAddr func(fp, ip string)
}

// Socket serves /api/fleet/pair and /api/fleet/connect.
type Socket struct {
	o    SocketOptions
	conn *connectLimiter // failed connects; Limiter is for pairing only
}

// NewSocket returns a Socket; Now and Log default to time.Now and slog.Default.
func NewSocket(o SocketOptions) *Socket {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	return &Socket{o: o, conn: newConnectLimiter(o.Now)}
}

// Handler returns the HTTP handler of the socket.
func (s *Socket) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/fleet/pair", s.pair)
	mux.HandleFunc("GET /api/fleet/connect", s.connect)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, pattern := mux.Handler(r); pattern == "" {
			switch r.URL.Path {
			case "/api/fleet/pair":
				w.Header().Set("Allow", http.MethodPost)
				writeProblem(w, http.StatusMethodNotAllowed, "method_not_allowed", "This path only supports POST.", "Use POST /api/fleet/pair.")
			case "/api/fleet/connect":
				w.Header().Set("Allow", http.MethodGet)
				writeProblem(w, http.StatusMethodNotAllowed, "method_not_allowed", "This path only supports GET.", "Use a WebSocket upgrade on /api/fleet/connect.")
			default:
				writeProblem(w, http.StatusNotFound, "not_found", "Not found.", "")
			}
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func writeProblem(w http.ResponseWriter, status int, code, detail, hint string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"title": http.StatusText(status), "status": status, "detail": detail, "code": code, "hint": hint,
	})
}

func clientIP(r *http.Request) string {
	if ip := r.Header.Get("X-Real-IP"); ip != "" {
		return ip
	}
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

func (s *Socket) tooMany(w http.ResponseWriter, wait time.Duration) {
	w.Header().Set("Retry-After", strconv.Itoa(max(int(math.Ceil(wait.Seconds())), 1)))
	writeProblem(w, http.StatusTooManyRequests, "rate_limited", "Too many attempts from this address.", "Wait before trying again.")
}

func (s *Socket) internal(w http.ResponseWriter, what string, err error) {
	s.o.Log.Error("fleet socket: "+what, "error", err)
	writeProblem(w, http.StatusInternalServerError, "internal_error", "Internal error.", "Check the npme log.")
}

// open reports whether the instance accepts fleet traffic: role managed or an open pairing.
func (s *Socket) open(ctx context.Context) (role string, open bool, err error) {
	role, err = s.o.Repo.Role(ctx)
	if err != nil {
		return "", false, err
	}
	if role == "managed" {
		return role, true, nil
	}
	var p Pairing
	ok, err := s.o.Repo.GetJSON(ctx, pairingKey, &p)
	if err != nil {
		return role, false, err
	}
	return role, ok && s.o.Now().Before(p.ExpiresAt), nil
}

func notOpen(w http.ResponseWriter) {
	writeProblem(w, http.StatusNotFound, "fleet_not_open", "This instance does not accept fleet connections.",
		"Make it a managed instance or create a pairing text first.")
}

func (s *Socket) pair(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	done, wait, ok := s.o.Limiter.Reserve(auth.IPKey(clientIP(r)))
	if !ok {
		s.tooMany(w, wait)
		return
	}
	failed := false
	defer func() { done(failed) }()

	role, open, err := s.open(ctx)
	if err != nil {
		s.internal(w, "check state", err)
		return
	}
	if !open {
		notOpen(w)
		return
	}
	switch role {
	case "controller":
		writeProblem(w, http.StatusConflict, "fleet_role_in_use", "This instance is a controller.", "A controller cannot be managed.")
		return
	case "managed":
		writeProblem(w, http.StatusConflict, "fleet_already_managed", "This instance is already managed.", "Leave the fleet on the managed instance first.")
		return
	}

	var req PairRequest
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxPairBody))
	if err == nil {
		err = json.Unmarshal(body, &req)
	}
	if err != nil || req.Secret == "" {
		failed = true
		writeProblem(w, http.StatusUnprocessableEntity, "invalid_input", "The body must be JSON with secret, controller_name and controller_key.", "")
		return
	}
	pairing, err := ConsumePairing(ctx, s.o.Repo, s.o.Now(), req.Secret)
	if err != nil {
		if errors.Is(err, ErrPairingInvalid) {
			failed = true
			writeProblem(w, http.StatusUnauthorized, "fleet_pairing_invalid", "The pairing text is invalid or expired.", "Create a new pairing text on the managed instance.")
			return
		}
		s.internal(w, "consume pairing", err)
		return
	}
	resp, err := s.o.Pair(WithAuditIP(withPairing(ctx, pairing), clientIP(r)), req)
	if errors.Is(err, ErrAlreadyManaged) {
		writeProblem(w, http.StatusConflict, "fleet_already_managed", "This instance is already managed.", "Leave the fleet on the managed instance first.")
		return
	}
	if errors.Is(err, ErrRoleInUse) {
		writeProblem(w, http.StatusConflict, "fleet_role_in_use", "This instance changed its fleet role while pairing.", "Try again.")
		return
	}
	if err != nil {
		s.internal(w, "pair", err)
		return
	}
	if k, _, _, _, perr := ssh.ParseAuthorizedKey([]byte(req.ControllerKey)); perr == nil {
		s.conn.resetKey(Fingerprint(k))
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

// connect serves the fleet connection. Failed attempts count per address and per address + presented key
// (connectLimiter): a refused key from one member never blocks another key from the same address.
func (s *Socket) connect(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	ip := clientIP(r)
	if wait := s.conn.wait(addrKey(ip)); wait > 0 {
		s.tooMany(w, wait)
		return
	}
	_, open, err := s.open(ctx)
	if err != nil {
		s.internal(w, "check state", err)
		return
	}
	if !open {
		notOpen(w)
		return
	}
	var (
		mu     sync.Mutex
		lastFP string // the key the client presented last
	)
	// ssh calls this twice per attempt: it only reads the limiter and remembers the key.
	authKey := func(key ssh.PublicKey) (string, bool) {
		fp := Fingerprint(key)
		mu.Lock()
		lastFP = fp
		mu.Unlock()
		if s.conn.wait(keyKey(ip, fp)) > 0 {
			return "", false
		}
		return s.o.Member.AuthKey(key)
	}
	conn, role, err := transport.Accept(w, r, s.o.Identity, authKey)
	if err != nil {
		keys := []string{addrKey(ip)}
		mu.Lock()
		if lastFP != "" {
			keys = append(keys, keyKey(ip, lastFP))
		}
		mu.Unlock()
		s.conn.fail(keys...)
		return
	}
	s.conn.reset(keyKey(ip, Fingerprint(conn.RemoteKey())))
	defer conn.Close()
	if role == "controller" {
		s.storeControllerAddr(ctx, ip)
		s.o.Member.ServeController(conn)
	} else {
		if s.o.OnPeerAddr != nil {
			s.o.OnPeerAddr(Fingerprint(conn.RemoteKey()), ip)
		}
		s.o.Member.ServePeer(conn)
	}
}

// storeControllerAddr keeps the controller's address as this instance sees it (kv fleet.controller_addr, canonical):
// it is never banned here (automatic fleet addresses) and reported in Health. Only a change is written.
func (s *Socket) storeControllerAddr(ctx context.Context, ip string) {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return
	}
	addr := a.WithZone("").Unmap().String()
	if ControllerAddr(ctx, s.o.Repo) == addr {
		return
	}
	if err := s.o.Repo.PutJSON(ctx, controllerAddrKey, map[string]string{"addr": addr}); err != nil {
		s.o.Log.Error("fleet socket: store the controller address", "error", err)
		return
	}
	if s.o.OnControllerAddr != nil {
		s.o.OnControllerAddr(addr)
	}
}

// ServePeerChannels accepts only ChanPeer channels of conn and calls handle with
// each as a net.Conn; every other channel type is rejected with ssh.Prohibited.
// It returns when conn ends.
func ServePeerChannels(conn *transport.Conn, handle func(net.Conn)) {
	for nc := range conn.Channels() {
		if nc.ChannelType() != transport.ChanPeer {
			_ = nc.Reject(ssh.Prohibited, "channel type not allowed")
			continue
		}
		ch, reqs, err := nc.Accept()
		if err != nil {
			continue
		}
		go ssh.DiscardRequests(reqs)
		go handle(transport.ChannelConn(ch))
	}
}
