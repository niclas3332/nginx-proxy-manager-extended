package api

import (
	"context"
	"errors"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/auth"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
)

const sessionMaxAge = 7 * 24 * time.Hour

// clientInfo is embedded in inputs that need the caller's address and user agent.
type clientInfo struct {
	ip string
	ua string
}

// Resolve implements huma.Resolver.
func (c *clientInfo) Resolve(ctx huma.Context) []error {
	c.ip = clientIP(ctx)
	c.ua = ctx.Header("User-Agent")
	return nil
}

type sessionOutput struct {
	SetCookie http.Cookie `header:"Set-Cookie"`
	Body      struct {
		Username string `json:"username" example:"admin" doc:"Name of the logged-in user"`
	}
}

func sessionCookieFor(value string, maxAge int) http.Cookie {
	return http.Cookie{
		Name:     sessionCookie,
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	}
}

func invalidUsername() error {
	return Err(http.StatusUnprocessableEntity, "invalid_username",
		"The username must not be empty.", "Send a non-empty username.")
}

func internalError() error {
	return Err(http.StatusInternalServerError, "internal_error",
		"Internal error.", "Try again later; if it persists, check the server logs.")
}

// tooManyAttempts returns the 429 problem with a Retry-After header in whole seconds.
func tooManyAttempts(retryAfter time.Duration) error {
	secs := max(int(math.Ceil(retryAfter.Seconds())), 1)
	return huma.ErrorWithHeaders(
		Err(http.StatusTooManyRequests, "too_many_attempts",
			"Too many failed attempts from this address.", "Wait before trying again."),
		http.Header{"Retry-After": {strconv.Itoa(secs)}})
}

type claimInput struct {
	clientInfo
	Body struct {
		Code     string `json:"code" doc:"One-time setup code printed in the server log or by the CLI"`
		Username string `json:"username" maxLength:"64" example:"admin" doc:"Name of the admin account to create"`
		Password string `json:"password" maxLength:"1024" doc:"Password of the admin account, at least 12 characters"`
	}
}

type statusOutput struct {
	Body struct {
		Claimed           bool `json:"claimed" doc:"True once the instance has an admin account"`
		PasskeysAvailable bool `json:"passkeys_available" doc:"True when this request came through the admin host, where passkeys work"`
	}
}

func registerSetup(h huma.API, d Deps) {
	Register(h, huma.Operation{
		OperationID: "get-setup-status",
		Method:      http.MethodGet,
		Path:        "/api/v1/setup/status",
		Summary:     "Get setup status",
		Tags:        []string{"setup"},
	}, OpMeta{Public: true}, func(ctx context.Context, _ *struct{}) (*statusOutput, error) {
		claimed, err := d.Setup.Claimed(ctx)
		if err != nil {
			d.Log.Error("setup status", "error", err)
			return nil, internalError()
		}
		out := &statusOutput{}
		out.Body.Claimed = claimed
		_, admin := adminRequestFrom(ctx)
		out.Body.PasskeysAvailable = admin && d.Passkeys != nil
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID:   "claim-instance",
		Method:        http.MethodPost,
		Path:          "/api/v1/setup/claim",
		Summary:       "Claim the instance with the setup code",
		Description:   "Creates the admin account and logs it in. Only works once. Needs the header X-NPME-Request: 1 (else 403 csrf_header_missing).",
		Tags:          []string{"setup"},
		DefaultStatus: http.StatusCreated,
	}, OpMeta{Public: true}, func(ctx context.Context, in *claimInput) (*sessionOutput, error) {
		username := strings.TrimSpace(in.Body.Username)
		if username == "" {
			return nil, invalidUsername()
		}
		// Claim runs argon2, so the attempt is reserved first.
		key := limitKey(in.ip)
		done, wait, ok := d.Limiter.Reserve(key)
		if !ok {
			return nil, tooManyAttempts(wait)
		}
		failed := false
		defer func() { done(failed) }()
		user, err := d.Setup.Claim(ctx, in.Body.Code, username, in.Body.Password)
		failed = errors.Is(err, auth.ErrInvalidSetupCode)
		switch {
		case errors.Is(err, auth.ErrAlreadyClaimed):
			return nil, Err(http.StatusConflict, "already_claimed",
				"This instance already has an admin account.", "Log in with the existing account.")
		case errors.Is(err, auth.ErrInvalidSetupCode):
			return nil, Err(http.StatusUnauthorized, "invalid_setup_code",
				"The setup code is wrong.", "Use the setup code from the server log (docker logs npme). Restart npme to print a new code.")
		case errors.Is(err, auth.ErrPasswordTooShort):
			return nil, Err(http.StatusUnprocessableEntity, "password_too_short",
				"The password is too short.", "Use a password with at least 12 characters.")
		case err != nil:
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				d.Log.Debug("claim instance: request ended", "error", err)
			} else {
				d.Log.Error("claim instance", "error", err)
			}
			return nil, internalError()
		}
		d.Limiter.Reset(key)
		actor := authz.SessionPrincipal(user.ID, user.Username)
		d.record(ctx, actor, in.ip, "setup.claimed", "user", user.ID, nil)
		d.loginSeen(ctx, user, in.ip, in.ua, "claim")
		return d.startSession(ctx, user, in.ip, in.ua)
	})
}

// loginSeen remembers the network of a successful login and publishes "login from a new address" when the user
// logged in from other networks before. A failure is only logged.
func (d Deps) loginSeen(ctx context.Context, user auth.User, ip, ua, method string) {
	if d.LoginIPs == nil {
		return
	}
	isNew, first, err := d.LoginIPs.Seen(ctx, user.ID, ip)
	if err != nil {
		d.Log.Error("record login address", "error", err)
		return
	}
	if !isNew || first || d.Events == nil {
		return
	}
	if len(ua) > 200 {
		ua = strings.ToValidUTF8(ua[:200], "")
	}
	d.Events.Publish(events.Event{
		Type:    events.LoginNewIP,
		Key:     user.ID + ":" + auth.IPKey(ip),
		Title:   "Login from a new address: " + ip,
		Message: user.Username + " logged in with " + method + " from " + ip + ".",
		Fields:  map[string]string{"username": user.Username, "ip": ip, "method": method, "user_agent": ua},
		Path:    "/audit",
	})
}

// startSession creates a session for the user and returns the login response.
func (d Deps) startSession(ctx context.Context, user auth.User, ip, ua string) (*sessionOutput, error) {
	token, _, err := d.Sessions.Create(ctx, user.ID, ip, ua)
	if err != nil {
		d.Log.Error("create session", "error", err)
		return nil, internalError()
	}
	out := &sessionOutput{SetCookie: sessionCookieFor(token, int(sessionMaxAge.Seconds()))}
	out.Body.Username = user.Username
	return out, nil
}

// record writes an audit entry. A failing audit log is logged but does not fail the request.
func (d Deps) record(ctx context.Context, actor authz.Principal, ip, action, targetKind, targetID string, details map[string]any) {
	if err := d.Audit.Record(ctx, actor, ip, action, targetKind, targetID, details); err != nil {
		d.Log.Error("record audit entry", "action", action, "error", err)
	}
}

// safeNext returns v when it is an in-app path, else "/" (same rules as web/src/lib/redirect.ts): it must start
// with one "/", not "//" or "/\", and have no control characters or backslashes.
func safeNext(v string) string {
	if v == "" || !strings.HasPrefix(v, "/") || strings.HasPrefix(v, "//") || strings.HasPrefix(v, "/\\") {
		return "/"
	}
	for _, r := range v {
		if r < 0x20 || r == 0x7f || r == '\\' {
			return "/"
		}
	}
	u, err := url.Parse(v)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil {
		return "/"
	}
	return v
}
