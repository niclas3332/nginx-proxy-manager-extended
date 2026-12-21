package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/auth"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
)

type passkeyBody struct {
	ID         string     `json:"id"`
	Name       string     `json:"name" example:"Laptop"`
	RPID       string     `json:"rp_id" example:"npme.example.com" doc:"Admin domain the passkey belongs to; it signs in only there"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at" nullable:"true" doc:"Last sign-in with this passkey; null when never used"`
}

func passkeyBodyOf(pk auth.Passkey) passkeyBody {
	return passkeyBody{ID: pk.ID, Name: pk.Name, RPID: pk.RPID, CreatedAt: pk.CreatedAt, LastUsedAt: pk.LastUsedAt}
}

type passkeyOutput struct {
	Body passkeyBody
}

type passkeyCeremonyOutput struct {
	Body struct {
		CeremonyID string         `json:"ceremony_id" doc:"Send it back with the response of the authenticator; valid once, for 5 minutes"`
		Options    map[string]any `json:"options" doc:"WebAuthn options ({\"publicKey\":{...}}) for navigator.credentials.create or .get"`
	}
}

type passkeyListOutput struct {
	Body struct {
		Available bool          `json:"available" doc:"True when this request came through the admin host, where passkeys can be added and used"`
		RPID      string        `json:"rp_id" doc:"Admin domain of this request; empty when passkeys are not available here"`
		Passkeys  []passkeyBody `json:"passkeys" doc:"Passkeys of the user for every admin domain, newest first"`
	}
}

type finishPasskeyRegistrationInput struct {
	clientInfo
	Body struct {
		CeremonyID string         `json:"ceremony_id" maxLength:"64"`
		Name       string         `json:"name" minLength:"1" maxLength:"64" example:"Laptop" doc:"Name that tells the passkey apart, for example the device"`
		Credential map[string]any `json:"credential" doc:"Response of navigator.credentials.create (PublicKeyCredential.toJSON())"`
	}
}

type renamePasskeyInput struct {
	clientInfo
	ID   string `path:"id" doc:"Passkey ID"`
	Body struct {
		Name string `json:"name" minLength:"1" maxLength:"64" example:"Phone"`
	}
}

type passkeyIDInput struct {
	clientInfo
	ID string `path:"id" doc:"Passkey ID"`
}

type beginPasskeyLoginInput struct {
	clientInfo
}

type finishPasskeyLoginInput struct {
	clientInfo
	Body struct {
		CeremonyID string         `json:"ceremony_id" maxLength:"64"`
		Credential map[string]any `json:"credential" doc:"Response of navigator.credentials.get (PublicKeyCredential.toJSON())"`
	}
}

func passkeysUnavailable() error {
	return Err(http.StatusConflict, "passkeys_unavailable",
		"Passkeys work only on your admin domain.",
		"Open npme through your admin host (https://<your admin domain>) to use passkeys.")
}

func passkeyInvalid(status int) error {
	return Err(status, "passkey_invalid",
		"The passkey could not be verified.", "Start again; the request is valid for 5 minutes.")
}

func passkeyNotFound() error {
	return Err(http.StatusNotFound, "passkey_not_found",
		"The passkey does not exist.", "List your passkeys with GET /api/v1/auth/passkeys.")
}

func passkeyNameInvalid() error {
	return Err(http.StatusUnprocessableEntity, "invalid_input",
		"The passkey name must be 1 to 64 characters without control characters.", "Send a shorter name.")
}

// passkeyRP returns the relying party of a request through the admin host, or 409 passkeys_unavailable.
func (d Deps) passkeyRP(ctx context.Context) (auth.RP, error) {
	rp, ok := adminRequestFrom(ctx)
	if !ok || d.Passkeys == nil {
		return auth.RP{}, passkeysUnavailable()
	}
	return rp, nil
}

// passkeyOptions decodes the options of the service into an object for the response.
func passkeyOptions(raw json.RawMessage) (map[string]any, error) {
	var m map[string]any
	err := json.Unmarshal(raw, &m)
	return m, err
}

const (
	passkeyLoginStarts       = 10 // per client network and passkeyLoginStartWindow
	passkeyLoginStartWindow  = time.Minute
	maxPasskeyLogErrorLength = 200
)

// loginStartBudget limits begin-passkey-login per client network (limitKey), so one address cannot push the
// admin's open sign-in out of the ceremony store (at most 64 ceremonies of 5 minutes; one address gets 50).
type loginStartBudget struct {
	mu        sync.Mutex
	now       func() time.Time
	starts    map[string][]time.Time
	lastSweep time.Time
}

// take counts one start of key. If ok is false, wait is the time until the next start is allowed.
func (b *loginStartBudget) take(key string) (wait time.Duration, ok bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	recent := func(list []time.Time) []time.Time {
		for len(list) > 0 && !list[0].After(now.Add(-passkeyLoginStartWindow)) {
			list = list[1:]
		}
		return list
	}
	if now.Sub(b.lastSweep) >= passkeyLoginStartWindow {
		for k, list := range b.starts {
			if len(recent(list)) == 0 {
				delete(b.starts, k)
			}
		}
		b.lastSweep = now
	}
	list := recent(b.starts[key])
	if len(list) >= passkeyLoginStarts {
		b.starts[key] = list
		return list[0].Add(passkeyLoginStartWindow).Sub(now), false
	}
	b.starts[key] = append(list, now)
	return 0, true
}

// shortError returns the error text for the log, cut to 200 bytes: errors of the passkey service can contain text
// chosen by the client.
func shortError(err error) string {
	s := err.Error()
	if len(s) <= maxPasskeyLogErrorLength {
		return s
	}
	return strings.ToValidUTF8(s[:maxPasskeyLogErrorLength], "") + "..."
}

func registerPasskeys(h huma.API, d Deps) {
	starts := &loginStartBudget{now: d.Now, starts: map[string][]time.Time{}}
	Register(h, huma.Operation{
		OperationID: "begin-passkey-registration",
		Method:      http.MethodPost,
		Path:        "/api/v1/auth/passkeys/registration",
		Summary:     "Start adding a passkey",
		Description: "Works only through the admin host (else 409 passkeys_unavailable). Pass the options to navigator.credentials.create and send the result to POST /api/v1/auth/passkeys.",
		Tags:        []string{"auth"},
	}, OpMeta{SessionOnly: true}, func(ctx context.Context, _ *struct{}) (*passkeyCeremonyOutput, error) {
		p, _ := authz.FromContext(ctx)
		rp, err := d.passkeyRP(ctx)
		if err != nil {
			return nil, err
		}
		user, err := d.Users.GetByID(ctx, p.UserID)
		if err != nil {
			d.Log.Error("begin passkey registration: load user", "error", err)
			return nil, internalError()
		}
		id, raw, err := d.Passkeys.BeginRegistration(ctx, rp, user)
		var options map[string]any
		if err == nil {
			options, err = passkeyOptions(raw)
		}
		if err != nil {
			d.Log.Error("begin passkey registration", "error", err)
			return nil, internalError()
		}
		out := &passkeyCeremonyOutput{}
		out.Body.CeremonyID, out.Body.Options = id, options
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID:   "finish-passkey-registration",
		Method:        http.MethodPost,
		Path:          "/api/v1/auth/passkeys",
		Summary:       "Add a passkey",
		Description:   "Verifies the response of navigator.credentials.create and stores the passkey for the admin domain of this request. Errors: 409 passkeys_unavailable (not through the admin host), 422 passkey_invalid (verification failed or the ceremony expired), 422 invalid_input (bad name).",
		Tags:          []string{"auth"},
		DefaultStatus: http.StatusCreated,
	}, OpMeta{SessionOnly: true}, func(ctx context.Context, in *finishPasskeyRegistrationInput) (*passkeyOutput, error) {
		p, _ := authz.FromContext(ctx)
		rp, err := d.passkeyRP(ctx)
		if err != nil {
			return nil, err
		}
		cred, err := json.Marshal(in.Body.Credential)
		if err != nil {
			return nil, passkeyInvalid(http.StatusUnprocessableEntity)
		}
		pk, err := d.Passkeys.FinishRegistration(ctx, rp, p.UserID, in.Body.CeremonyID, in.Body.Name, cred)
		switch {
		case errors.Is(err, auth.ErrPasskeyName):
			return nil, passkeyNameInvalid()
		case errors.Is(err, auth.ErrPasskeyInvalid):
			d.Log.Warn("passkey registration failed", "rp_id", rp.ID, "error", shortError(err))
			return nil, passkeyInvalid(http.StatusUnprocessableEntity) // a 401 would log the UI out
		case err != nil:
			d.Log.Error("finish passkey registration", "error", err)
			return nil, internalError()
		}
		d.record(ctx, p, in.ip, "auth.passkey_added", "passkey", pk.ID, map[string]any{"name": pk.Name})
		return &passkeyOutput{Body: passkeyBodyOf(pk)}, nil
	})

	Register(h, huma.Operation{
		OperationID: "list-passkeys",
		Method:      http.MethodGet,
		Path:        "/api/v1/auth/passkeys",
		Summary:     "List the passkeys of the logged-in user",
		Tags:        []string{"auth"},
	}, OpMeta{SessionOnly: true, FleetSession: true}, func(ctx context.Context, _ *struct{}) (*passkeyListOutput, error) {
		p, _ := authz.FromContext(ctx)
		out := &passkeyListOutput{}
		out.Body.Passkeys = []passkeyBody{}
		if d.Passkeys == nil {
			return out, nil
		}
		if rp, err := d.passkeyRP(ctx); err == nil {
			out.Body.Available, out.Body.RPID = true, rp.ID
		}
		list, err := d.Passkeys.List(ctx, p.UserID)
		if err != nil {
			d.Log.Error("list passkeys", "error", err)
			return nil, internalError()
		}
		for _, pk := range list {
			out.Body.Passkeys = append(out.Body.Passkeys, passkeyBodyOf(pk))
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "rename-passkey",
		Method:      http.MethodPut,
		Path:        "/api/v1/auth/passkeys/{id}",
		Summary:     "Rename a passkey",
		Description: "Errors: 404 passkey_not_found, 422 invalid_input (bad name).",
		Tags:        []string{"auth"},
	}, OpMeta{SessionOnly: true, FleetSession: true}, func(ctx context.Context, in *renamePasskeyInput) (*passkeyOutput, error) {
		p, _ := authz.FromContext(ctx)
		if d.Passkeys == nil {
			return nil, passkeyNotFound()
		}
		pk, err := d.Passkeys.Rename(ctx, p.UserID, in.ID, in.Body.Name)
		switch {
		case errors.Is(err, auth.ErrPasskeyName):
			return nil, passkeyNameInvalid()
		case errors.Is(err, auth.ErrPasskeyNotFound):
			return nil, passkeyNotFound()
		case err != nil:
			d.Log.Error("rename passkey", "error", err)
			return nil, internalError()
		}
		d.record(ctx, p, in.ip, "auth.passkey_renamed", "passkey", pk.ID, map[string]any{"name": pk.Name})
		return &passkeyOutput{Body: passkeyBodyOf(pk)}, nil
	})

	Register(h, huma.Operation{
		OperationID:   "delete-passkey",
		Method:        http.MethodDelete,
		Path:          "/api/v1/auth/passkeys/{id}",
		Summary:       "Delete a passkey",
		Description:   "Errors: 404 passkey_not_found.",
		Tags:          []string{"auth"},
		DefaultStatus: http.StatusNoContent,
	}, OpMeta{SessionOnly: true, FleetSession: true}, func(ctx context.Context, in *passkeyIDInput) (*struct{}, error) {
		p, _ := authz.FromContext(ctx)
		if d.Passkeys == nil {
			return nil, passkeyNotFound()
		}
		pk, err := d.Passkeys.Delete(ctx, p.UserID, in.ID)
		switch {
		case errors.Is(err, auth.ErrPasskeyNotFound):
			return nil, passkeyNotFound()
		case err != nil:
			d.Log.Error("delete passkey", "error", err)
			return nil, internalError()
		}
		d.record(ctx, p, in.ip, "auth.passkey_deleted", "passkey", pk.ID, map[string]any{"name": pk.Name})
		return nil, nil
	})

	Register(h, huma.Operation{
		OperationID: "begin-passkey-login",
		Method:      http.MethodPost,
		Path:        "/api/v1/auth/passkey-login/options",
		Summary:     "Start a sign-in with a passkey",
		Description: "Works only through the admin host (else 409 passkeys_unavailable). Pass the options to navigator.credentials.get and send the result to POST /api/v1/auth/passkey-login. At most 10 starts per minute per address (429 too_many_attempts); 403 password_login_disabled while sign-in with OIDC only is on. Needs the header X-NPME-Request: 1 (else 403 csrf_header_missing).",
		Tags:        []string{"auth"},
	}, OpMeta{Public: true}, func(ctx context.Context, in *beginPasskeyLoginInput) (*passkeyCeremonyOutput, error) {
		rp, err := d.passkeyRP(ctx)
		if err != nil {
			return nil, err
		}
		if err := d.passwordLoginOff(ctx); err != nil {
			return nil, err
		}
		if wait, ok := starts.take(limitKey(in.ip)); !ok {
			return nil, tooManyAttempts(wait)
		}
		id, raw, err := d.Passkeys.BeginLogin(ctx, rp)
		var options map[string]any
		if err == nil {
			options, err = passkeyOptions(raw)
		}
		if err != nil {
			d.Log.Error("begin passkey login", "error", err)
			return nil, internalError()
		}
		out := &passkeyCeremonyOutput{}
		out.Body.CeremonyID, out.Body.Options = id, options
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "finish-passkey-login",
		Method:      http.MethodPost,
		Path:        "/api/v1/auth/passkey-login",
		Summary:     "Sign in with a passkey",
		Description: "Verifies the response of navigator.credentials.get and returns a session cookie. A passkey sign-in needs no password and no TOTP code: the passkey checks possession and the PIN or biometric of the device. Errors: 409 passkeys_unavailable (not through the admin host), 401 passkey_invalid, 403 password_login_disabled (sign-in with OIDC only is on), 429 too_many_attempts. Needs the header X-NPME-Request: 1 (else 403 csrf_header_missing).",
		Tags:        []string{"auth"},
	}, OpMeta{Public: true}, func(ctx context.Context, in *finishPasskeyLoginInput) (*sessionOutput, error) {
		rp, err := d.passkeyRP(ctx)
		if err != nil {
			return nil, err
		}
		if err := d.passwordLoginOff(ctx); err != nil {
			return nil, err
		}
		key := limitKey(in.ip)
		done, wait, ok := d.Limiter.Reserve(key)
		if !ok {
			return nil, tooManyAttempts(wait)
		}
		failed := false
		defer func() { done(failed) }()

		cred, err := json.Marshal(in.Body.Credential)
		if err == nil {
			var user auth.User
			user, _, err = d.Passkeys.FinishLogin(ctx, rp, in.Body.CeremonyID, cred)
			if err == nil {
				d.Limiter.Reset(key)
				d.record(ctx, authz.SessionPrincipal(user.ID, user.Username), in.ip, "auth.login", "user", user.ID,
					map[string]any{"method": "passkey"})
				d.loginSeen(ctx, user, in.ip, in.ua, "passkey")
				return d.startSession(ctx, user, in.ip, in.ua)
			}
			if !errors.Is(err, auth.ErrPasskeyInvalid) {
				d.Log.Error("finish passkey login", "error", err)
				return nil, internalError()
			}
		}
		failed = true
		d.Log.Warn("passkey login failed", "rp_id", rp.ID, "ip", in.ip, "error", shortError(err))
		d.record(ctx, authz.Principal{Kind: authz.PrincipalAnonymous}, in.ip, "auth.login_failed", "", "",
			map[string]any{"reason": "passkey_invalid", "method": "passkey"})
		return nil, passkeyInvalid(http.StatusUnauthorized)
	})
}
