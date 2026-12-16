package auth

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

const (
	passkeyRPName          = "npme"
	passkeyCeremonyTTL     = 5 * time.Minute
	maxLoginCeremonies     = 64
	maxRegisterCeremonies  = 16 // own cap, so a flood of public login begins cannot evict a registration
	maxPasskeyNameRunes    = 64
	passkeyCeremonyIDBytes = 16
	maxPasskeyErrorDetail  = 200
)

var (
	// ErrPasskeyInvalid is returned for every failed ceremony: a failed verification, an unknown, expired or already
	// used ceremony, a ceremony of the other kind or of another RP, and an unknown user or credential.
	ErrPasskeyInvalid  = errors.New("passkey verification failed")
	ErrPasskeyNotFound = errors.New("passkey not found")
	ErrPasskeyName     = errors.New("passkey name must be 1 to 64 characters")
)

// RP is the WebAuthn relying party of a request: ID = admin domain, Origin = "https://<host[:port]>".
type RP struct{ ID, Origin string }

// Passkey is the public metadata of a stored passkey. The stored credential itself is never returned.
type Passkey struct {
	ID, UserID, RPID, Name string
	CreatedAt              time.Time
	LastUsedAt             *time.Time
}

type ceremonyKind int

const (
	ceremonyRegister ceremonyKind = iota + 1
	ceremonyLogin
)

// ceremony is the server side state of one WebAuthn ceremony. It lives only in memory (Ruling 12).
type ceremony struct {
	kind    ceremonyKind
	rpID    string
	userID  string // registration only
	session webauthn.SessionData
	expires time.Time
}

// Passkeys registers passkeys (discoverable WebAuthn credentials) and signs users in with them.
type Passkeys struct {
	s     *store.Store
	users *Users
	now   func() time.Time

	mu         sync.Mutex
	ceremonies map[string]ceremony
}

func NewPasskeys(s *store.Store, users *Users, now func() time.Time) *Passkeys {
	return &Passkeys{s: s, users: users, now: now, ceremonies: map[string]ceremony{}}
}

// put stores a ceremony and returns its random ID. Expired ceremonies are removed; when the cap of its kind is
// reached (64 login, 16 registration ceremonies), the oldest ceremony of that kind is dropped.
func (p *Passkeys) put(c ceremony) (string, error) {
	raw := make([]byte, passkeyCeremonyIDBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	id := base64.RawURLEncoding.EncodeToString(raw)
	now := p.now()
	c.expires = now.Add(passkeyCeremonyTTL)

	p.mu.Lock()
	defer p.mu.Unlock()
	for k, v := range p.ceremonies {
		if !now.Before(v.expires) {
			delete(p.ceremonies, k)
		}
	}
	limit := maxLoginCeremonies
	if c.kind == ceremonyRegister {
		limit = maxRegisterCeremonies
	}
	for {
		n, oldest := 0, ""
		for k, v := range p.ceremonies {
			if v.kind != c.kind {
				continue
			}
			n++
			if oldest == "" || v.expires.Before(p.ceremonies[oldest].expires) {
				oldest = k
			}
		}
		if n < limit {
			break
		}
		delete(p.ceremonies, oldest)
	}
	p.ceremonies[id] = c
	return id, nil
}

// take removes the ceremony before it is checked, so every attempt (also a failed one) uses it up.
func (p *Passkeys) take(id string, kind ceremonyKind, rpID string) (ceremony, error) {
	p.mu.Lock()
	c, ok := p.ceremonies[id]
	delete(p.ceremonies, id)
	p.mu.Unlock()
	if !ok || c.kind != kind || c.rpID != rpID || !p.now().Before(c.expires) {
		return ceremony{}, ErrPasskeyInvalid
	}
	return c, nil
}

func newWebAuthn(rp RP) (*webauthn.WebAuthn, error) {
	w, err := webauthn.New(&webauthn.Config{RPID: rp.ID, RPDisplayName: passkeyRPName, RPOrigins: []string{rp.Origin}})
	if err != nil {
		return nil, fmt.Errorf("webauthn relying party %q: %w", rp.ID, err)
	}
	return w, nil
}

// invalid maps a go-webauthn error to ErrPasskeyInvalid. For the log it keeps the error type and the details of a
// protocol error, cut to 200 bytes: the details can contain client-chosen text (DevInfo is never kept).
func invalid(err error) error {
	var perr *protocol.Error
	if !errors.As(err, &perr) {
		return ErrPasskeyInvalid
	}
	details := perr.Details
	if len(details) > maxPasskeyErrorDetail {
		details = strings.ToValidUTF8(details[:maxPasskeyErrorDetail], "")
	}
	return fmt.Errorf("%w: %s: %q", ErrPasskeyInvalid, perr.Type, details)
}

// storedPasskey is one row with its decoded credential.
type storedPasskey struct {
	Passkey
	cred webauthn.Credential
}

// webauthnUser is a user as go-webauthn sees it: the user handle is the 16 bytes of the user's UUID, the
// credentials are the user's passkeys of one RP.
type webauthnUser struct {
	user     User
	handle   []byte
	passkeys []storedPasskey
}

func (u *webauthnUser) WebAuthnID() []byte          { return u.handle }
func (u *webauthnUser) WebAuthnName() string        { return u.user.Username }
func (u *webauthnUser) WebAuthnDisplayName() string { return u.user.Username }
func (u *webauthnUser) WebAuthnCredentials() []webauthn.Credential {
	creds := make([]webauthn.Credential, len(u.passkeys))
	for i, pk := range u.passkeys {
		creds[i] = pk.cred
	}
	return creds
}

// loadUser returns the user with its passkeys of rpID.
func (p *Passkeys) loadUser(ctx context.Context, user User, rpID string) (*webauthnUser, error) {
	id, err := uuid.Parse(user.ID)
	if err != nil {
		return nil, err
	}
	rows, err := p.s.DB.QueryContext(ctx, p.s.Rebind(
		"SELECT id, user_id, rp_id, name, created_at, last_used_at, credential_json FROM passkeys WHERE user_id = ? AND rp_id = ?"),
		user.ID, rpID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	u := &webauthnUser{user: user, handle: id[:]}
	for rows.Next() {
		var (
			sp  storedPasskey
			raw string
		)
		if err := scanPasskey(rows, &sp.Passkey, &raw); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(raw), &sp.cred); err != nil {
			return nil, fmt.Errorf("decode passkey %s: %w", sp.ID, err)
		}
		u.passkeys = append(u.passkeys, sp)
	}
	return u, rows.Err()
}

type scanner interface{ Scan(dest ...any) error }

const passkeyColumns = "SELECT id, user_id, rp_id, name, created_at, last_used_at FROM passkeys WHERE "

// scanPasskey scans the passkeyColumns and, when extra is given, the columns after them.
func scanPasskey(row scanner, pk *Passkey, extra ...any) error {
	var (
		created  int64
		lastUsed sql.NullInt64
	)
	dest := append([]any{&pk.ID, &pk.UserID, &pk.RPID, &pk.Name, &created, &lastUsed}, extra...)
	if err := row.Scan(dest...); err != nil {
		return err
	}
	pk.CreatedAt = time.UnixMilli(created).UTC()
	pk.LastUsedAt = nil
	if lastUsed.Valid {
		t := time.UnixMilli(lastUsed.Int64).UTC()
		pk.LastUsedAt = &t
	}
	return nil
}

func (p *Passkeys) get(ctx context.Context, userID, id string) (Passkey, error) {
	var pk Passkey
	err := scanPasskey(p.s.DB.QueryRowContext(ctx, p.s.Rebind(passkeyColumns+"id = ? AND user_id = ?"), id, userID), &pk)
	if errors.Is(err, sql.ErrNoRows) {
		return Passkey{}, ErrPasskeyNotFound
	}
	return pk, err
}

// checkPasskeyName trims the name and checks it: 1 to 64 characters of valid UTF-8 without control (Cc) and
// format (Cf, e.g. U+202E right-to-left override) characters.
func checkPasskeyName(name string) (string, error) {
	name = strings.TrimSpace(name)
	n := utf8.RuneCountInString(name)
	bad := func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }
	if n == 0 || n > maxPasskeyNameRunes || !utf8.ValidString(name) || strings.IndexFunc(name, bad) >= 0 {
		return "", ErrPasskeyName
	}
	return name, nil
}

// BeginRegistration starts adding a passkey for user on rp. It returns the ceremony ID and the creation options
// ({"publicKey":{...}}) for navigator.credentials.create.
func (p *Passkeys) BeginRegistration(ctx context.Context, rp RP, user User) (string, json.RawMessage, error) {
	w, err := newWebAuthn(rp)
	if err != nil {
		return "", nil, err
	}
	u, err := p.loadUser(ctx, user, rp.ID)
	if err != nil {
		return "", nil, err
	}
	creation, session, err := w.BeginRegistration(u,
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{UserVerification: protocol.VerificationRequired}),
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired),
		webauthn.WithConveyancePreference(protocol.PreferNoAttestation),
		webauthn.WithExclusions(webauthn.Credentials(u.WebAuthnCredentials()).CredentialDescriptors()),
	)
	if err != nil {
		return "", nil, err
	}
	options, err := json.Marshal(creation)
	if err != nil {
		return "", nil, err
	}
	id, err := p.put(ceremony{kind: ceremonyRegister, rpID: rp.ID, userID: user.ID, session: *session})
	if err != nil {
		return "", nil, err
	}
	return id, options, nil
}

// FinishRegistration verifies the response of navigator.credentials.create and stores the passkey for rp.
func (p *Passkeys) FinishRegistration(ctx context.Context, rp RP, userID, ceremonyID, name string, credential []byte) (Passkey, error) {
	name, err := checkPasskeyName(name)
	if err != nil {
		return Passkey{}, err
	}
	c, err := p.take(ceremonyID, ceremonyRegister, rp.ID)
	if err != nil {
		return Passkey{}, err
	}
	if c.userID != userID {
		return Passkey{}, ErrPasskeyInvalid
	}
	user, err := p.users.GetByID(ctx, userID)
	if errors.Is(err, ErrNotFound) {
		return Passkey{}, ErrPasskeyInvalid
	}
	if err != nil {
		return Passkey{}, err
	}
	u, err := p.loadUser(ctx, user, rp.ID)
	if err != nil {
		return Passkey{}, err
	}
	w, err := newWebAuthn(rp)
	if err != nil {
		return Passkey{}, err
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(credential)
	if err != nil {
		return Passkey{}, invalid(err)
	}
	cred, err := w.CreateCredential(u, c.session, parsed)
	if err != nil {
		return Passkey{}, invalid(err)
	}
	credJSON, err := json.Marshal(cred)
	if err != nil {
		return Passkey{}, err
	}
	id, err := uuid.NewV7()
	if err != nil {
		return Passkey{}, err
	}
	now := p.now().UTC().UnixMilli()
	_, err = p.s.DB.ExecContext(ctx, p.s.Rebind(
		"INSERT INTO passkeys (id, user_id, rp_id, credential_id, name, credential_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)"),
		id.String(), userID, rp.ID, base64.RawURLEncoding.EncodeToString(cred.ID), name, string(credJSON), now)
	if store.IsUniqueViolation(err) {
		// The credential is already registered (for this or another user or RP).
		return Passkey{}, ErrPasskeyInvalid
	}
	if err != nil {
		return Passkey{}, err
	}
	return Passkey{ID: id.String(), UserID: userID, RPID: rp.ID, Name: name, CreatedAt: time.UnixMilli(now).UTC()}, nil
}

// BeginLogin starts a passwordless sign-in on rp. It returns the ceremony ID and the request options
// ({"publicKey":{...}}) for navigator.credentials.get.
func (p *Passkeys) BeginLogin(ctx context.Context, rp RP) (string, json.RawMessage, error) {
	w, err := newWebAuthn(rp)
	if err != nil {
		return "", nil, err
	}
	assertion, session, err := w.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return "", nil, err
	}
	options, err := json.Marshal(assertion)
	if err != nil {
		return "", nil, err
	}
	id, err := p.put(ceremony{kind: ceremonyLogin, rpID: rp.ID, session: *session})
	if err != nil {
		return "", nil, err
	}
	return id, options, nil
}

// FinishLogin verifies the response of navigator.credentials.get and returns the user and the passkey. Only a
// passkey registered for rp can sign in. A sign counter that did not increase (possible cloned authenticator)
// fails with ErrPasskeyInvalid.
func (p *Passkeys) FinishLogin(ctx context.Context, rp RP, ceremonyID string, credential []byte) (User, Passkey, error) {
	c, err := p.take(ceremonyID, ceremonyLogin, rp.ID)
	if err != nil {
		return User{}, Passkey{}, err
	}
	w, err := newWebAuthn(rp)
	if err != nil {
		return User{}, Passkey{}, err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(credential)
	if err != nil {
		return User{}, Passkey{}, invalid(err)
	}

	var (
		owner     *webauthnUser
		lookupErr error
	)
	handler := func(_, userHandle []byte) (webauthn.User, error) {
		id, err := uuid.FromBytes(userHandle)
		if err != nil {
			return nil, errors.New("user handle is not a user ID")
		}
		user, err := p.users.GetByID(ctx, id.String())
		if errors.Is(err, ErrNotFound) {
			return nil, errors.New("unknown user")
		}
		if err == nil {
			owner, err = p.loadUser(ctx, user, rp.ID)
		}
		if err != nil {
			lookupErr = err
			return nil, errors.New("user lookup failed")
		}
		return owner, nil
	}
	_, cred, err := w.ValidatePasskeyLogin(handler, c.session, parsed)
	if lookupErr != nil {
		return User{}, Passkey{}, lookupErr
	}
	if err != nil {
		return User{}, Passkey{}, invalid(err)
	}
	if cred.Authenticator.CloneWarning {
		return User{}, Passkey{}, fmt.Errorf("%w: sign counter did not increase (possible cloned authenticator)", ErrPasskeyInvalid)
	}

	// go-webauthn found the credential among owner's passkeys of rp; find its row.
	var pk *storedPasskey
	for i := range owner.passkeys {
		if string(owner.passkeys[i].cred.ID) == string(cred.ID) {
			pk = &owner.passkeys[i]
		}
	}
	if pk == nil || pk.RPID != rp.ID {
		return User{}, Passkey{}, ErrPasskeyInvalid
	}
	credJSON, err := json.Marshal(cred)
	if err != nil {
		return User{}, Passkey{}, err
	}
	now := p.now().UTC().UnixMilli()
	res, err := p.s.DB.ExecContext(ctx, p.s.Rebind(
		"UPDATE passkeys SET credential_json = ?, last_used_at = ? WHERE id = ? AND user_id = ? AND rp_id = ?"),
		string(credJSON), now, pk.ID, owner.user.ID, rp.ID)
	if err != nil {
		return User{}, Passkey{}, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return User{}, Passkey{}, err
	} else if n == 0 {
		// Deleted while the ceremony ran.
		return User{}, Passkey{}, ErrPasskeyInvalid
	}
	used := time.UnixMilli(now).UTC()
	key := pk.Passkey
	key.LastUsedAt = &used
	return owner.user, key, nil
}

// List returns the passkeys of a user for every RP, newest first.
func (p *Passkeys) List(ctx context.Context, userID string) ([]Passkey, error) {
	rows, err := p.s.DB.QueryContext(ctx, p.s.Rebind(passkeyColumns+"user_id = ? ORDER BY created_at DESC, id DESC"), userID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	list := []Passkey{}
	for rows.Next() {
		var pk Passkey
		if err := scanPasskey(rows, &pk); err != nil {
			return nil, err
		}
		list = append(list, pk)
	}
	return list, rows.Err()
}

// Rename sets the name of a passkey of the user.
func (p *Passkeys) Rename(ctx context.Context, userID, id, name string) (Passkey, error) {
	name, err := checkPasskeyName(name)
	if err != nil {
		return Passkey{}, err
	}
	res, err := p.s.DB.ExecContext(ctx, p.s.Rebind("UPDATE passkeys SET name = ? WHERE id = ? AND user_id = ?"), name, id, userID)
	if err != nil {
		return Passkey{}, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return Passkey{}, err
	} else if n == 0 {
		return Passkey{}, ErrPasskeyNotFound
	}
	return p.get(ctx, userID, id)
}

// Delete removes a passkey of the user and returns it.
func (p *Passkeys) Delete(ctx context.Context, userID, id string) (Passkey, error) {
	pk, err := p.get(ctx, userID, id)
	if err != nil {
		return Passkey{}, err
	}
	res, err := p.s.DB.ExecContext(ctx, p.s.Rebind("DELETE FROM passkeys WHERE id = ? AND user_id = ?"), id, userID)
	if err != nil {
		return Passkey{}, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return Passkey{}, err
	} else if n == 0 {
		return Passkey{}, ErrPasskeyNotFound
	}
	return pk, nil
}
