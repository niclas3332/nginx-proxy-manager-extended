package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"

	"github.com/danielgtaylor/huma/v2"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/auth"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
)

var (
	dummyHashOnce sync.Once
	dummyHash     string
)

// verifyDummy burns the same time as a real password check, so unknown users
// cannot be told apart from wrong passwords by response time.
func verifyDummy(ctx context.Context, password string) {
	// The dummy hash is cached for the whole process, so it must not depend on this request's context.
	dummyHashOnce.Do(func() { dummyHash, _ = auth.HashPassword(context.Background(), "npme-dummy-password") })
	_, _ = auth.VerifyPassword(ctx, password, dummyHash)
}

type loginInput struct {
	clientInfo
	Body struct {
		Username string `json:"username" maxLength:"64" example:"admin" doc:"Account name"`
		Password string `json:"password" maxLength:"1024" doc:"Account password"`
		TOTPCode string `json:"totp_code,omitempty" example:"123456" doc:"Current TOTP code; required when TOTP is enabled"`
	}
}

type logoutInput struct {
	clientInfo
	Session string `cookie:"__Host-npme_session"`
}

type logoutOutput struct {
	SetCookie http.Cookie `header:"Set-Cookie"`
}

type grantBody struct {
	Scope string `json:"scope" example:"hosts:read"`
	Kind  string `json:"kind" example:"*"`
	ID    string `json:"id" example:"*"`
}

type meOutput struct {
	Body struct {
		Kind        string      `json:"kind" enum:"session,token" doc:"How the caller is authenticated"`
		Label       string      `json:"label" doc:"Username for sessions, token name for API tokens"`
		Username    string      `json:"username,omitempty" doc:"Username; only for sessions"`
		TOTPEnabled *bool       `json:"totp_enabled,omitempty" doc:"Whether TOTP is enabled; only for sessions"`
		SetupWizard string      `json:"setup_wizard,omitempty" enum:"in_progress,completed,skipped" doc:"State of the setup wizard; only for sessions. The UI sends the user to the wizard while it is in_progress."`
		Grants      []grantBody `json:"grants" doc:"Scopes and resources the caller may use"`
	}
}

type enrollOutput struct {
	Body struct {
		Secret     string `json:"secret" doc:"Base32 TOTP secret"`
		OTPAuthURL string `json:"otpauth_url" doc:"otpauth:// URL for authenticator apps and QR codes"`
	}
}

type codeInput struct {
	clientInfo
	Body struct {
		Code string `json:"code" example:"123456" doc:"Current TOTP code"`
	}
}

type changePasswordInput struct {
	clientInfo
	Body struct {
		CurrentPassword string `json:"current_password" maxLength:"1024" doc:"The password in use now"`
		NewPassword     string `json:"new_password" maxLength:"1024" doc:"The new password, at least 12 characters"`
	}
}

func invalidCredentials() error {
	return Err(http.StatusUnauthorized, "invalid_credentials",
		"Username or password is wrong.", "Check the username and password and try again.")
}

func totpInvalid() error {
	return Err(http.StatusUnauthorized, "totp_invalid",
		"The TOTP code is wrong or was already used.", "Wait for the next code from your authenticator app and try again.")
}

func registerAuth(h huma.API, d Deps) {
	Register(h, huma.Operation{
		OperationID: "login",
		Method:      http.MethodPost,
		Path:        "/api/v1/auth/login",
		Summary:     "Log in with username and password",
		Description: "Needs the header X-NPME-Request: 1 (else 403 csrf_header_missing). Scripts should use API tokens. 403 password_login_disabled while sign-in with OIDC only is on.",
		Tags:        []string{"auth"},
	}, OpMeta{Public: true}, func(ctx context.Context, in *loginInput) (*sessionOutput, error) {
		if err := d.passwordLoginOff(ctx); err != nil {
			return nil, err
		}
		username := strings.TrimSpace(in.Body.Username)
		if username == "" {
			return nil, invalidUsername()
		}
		// Password checks run argon2, so the attempt is reserved first.
		key := limitKey(in.ip)
		done, wait, ok := d.Limiter.Reserve(key)
		if !ok {
			return nil, tooManyAttempts(wait)
		}
		failed := false
		defer func() { done(failed) }()
		anon := authz.Principal{Kind: authz.PrincipalAnonymous, Label: username}
		fail := func(reason string, err error) (*sessionOutput, error) {
			failed = true
			d.record(ctx, anon, in.ip, "auth.login_failed", "", "", map[string]any{"reason": reason})
			return nil, err
		}

		user, hash, err := d.Users.GetByUsername(ctx, username)
		if errors.Is(err, auth.ErrNotFound) {
			verifyDummy(ctx, in.Body.Password)
			return fail("invalid_credentials", invalidCredentials())
		}
		if err != nil {
			d.Log.Error("login: load user", "error", err)
			return nil, internalError()
		}
		match, err := auth.VerifyPassword(ctx, in.Body.Password, hash)
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				d.Log.Debug("login: request ended while verifying password", "error", err)
			} else {
				d.Log.Error("login: verify password", "error", err)
			}
			return nil, internalError()
		}
		if !match {
			return fail("invalid_credentials", invalidCredentials())
		}
		if user.TOTPEnabled {
			if in.Body.TOTPCode == "" {
				return nil, Err(http.StatusUnauthorized, "totp_required",
					"A TOTP code is required.", "Send the current code from your authenticator app as \"totp_code\".")
			}
			err := d.TOTP.Verify(ctx, user.ID, in.Body.TOTPCode)
			if errors.Is(err, auth.ErrTOTPInvalid) || errors.Is(err, auth.ErrTOTPReplay) {
				return fail("totp_invalid", totpInvalid())
			}
			if err != nil {
				d.Log.Error("login: verify totp", "error", err)
				return nil, internalError()
			}
		}
		d.Limiter.Reset(key)
		d.record(ctx, authz.SessionPrincipal(user.ID, user.Username), in.ip, "auth.login", "user", user.ID, nil)
		d.loginSeen(ctx, user, in.ip, in.ua, "password")
		return d.startSession(ctx, user, in.ip, in.ua)
	})

	Register(h, huma.Operation{
		OperationID:   "logout",
		Method:        http.MethodPost,
		Path:          "/api/v1/auth/logout",
		Summary:       "Log out and clear the session cookie",
		Tags:          []string{"auth"},
		DefaultStatus: http.StatusNoContent,
	}, OpMeta{SessionOnly: true}, func(ctx context.Context, in *logoutInput) (*logoutOutput, error) {
		p, _ := authz.FromContext(ctx)
		sess, err := d.Sessions.Lookup(ctx, in.Session)
		if err == nil {
			err = d.Sessions.Revoke(ctx, sess.ID)
		}
		if err != nil && !errors.Is(err, auth.ErrSessionInvalid) {
			d.Log.Error("logout", "error", err)
			return nil, internalError()
		}
		d.record(ctx, p, in.ip, "auth.logout", "user", p.UserID, nil)
		return &logoutOutput{SetCookie: sessionCookieFor("", -1)}, nil
	})

	Register(h, huma.Operation{
		OperationID: "change-password",
		Method:      http.MethodPost,
		Path:        "/api/v1/auth/password",
		Summary:     "Change the password of the logged-in user",
		Description: "Ends every session of the user, including other browsers, and returns a new session cookie. API tokens stay valid; revoke them on the Tokens page if needed. Through the fleet proxy (a controller user logged in with a session) it changes the password of this instance's user and returns no cookie.",
		Tags:        []string{"auth"},
	}, OpMeta{SessionOnly: true, FleetSession: true}, func(ctx context.Context, in *changePasswordInput) (*sessionOutput, error) {
		p, _ := authz.FromContext(ctx)
		// The password check runs argon2, so the attempt is reserved first.
		done, wait, ok := d.Limiter.Reserve(limitKey(in.ip))
		if !ok {
			return nil, tooManyAttempts(wait)
		}
		failed := false
		defer func() { done(failed) }()

		user, err := d.Users.GetByID(ctx, p.UserID)
		var hash string
		if err == nil {
			user, hash, err = d.Users.GetByUsername(ctx, user.Username)
		}
		if err != nil {
			d.Log.Error("change password: load user", "error", err)
			return nil, internalError()
		}
		match, err := auth.VerifyPassword(ctx, in.Body.CurrentPassword, hash)
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				d.Log.Debug("change password: request ended while verifying password", "error", err)
			} else {
				d.Log.Error("change password: verify password", "error", err)
			}
			return nil, internalError()
		}
		if !match {
			failed = true
			d.record(ctx, p, in.ip, "auth.password_change_failed", "user", user.ID, nil)
			// 403, not 401: the session is still valid, so the UI must not log the user out.
			return nil, Err(http.StatusForbidden, "wrong_password",
				"The current password is wrong.", "Enter the password you use to log in now.")
		}
		// SetPassword also deletes every session of the user in the same transaction.
		err = d.Users.SetPassword(ctx, user.ID, in.Body.NewPassword)
		switch {
		case errors.Is(err, auth.ErrPasswordTooShort):
			return nil, Err(http.StatusUnprocessableEntity, "password_too_short",
				"The new password is too short.", "Use a password with at least 12 characters.")
		case err != nil:
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				d.Log.Debug("change password: request ended", "error", err)
			} else {
				d.Log.Error("change password: set password", "error", err)
			}
			return nil, internalError()
		}
		d.record(ctx, p, in.ip, "auth.password_changed", "user", user.ID, nil)
		if p.Kind == authz.PrincipalFleet {
			// a controller user changed it through the fleet: no session here (the proxy drops cookies anyway)
			out := &sessionOutput{}
			out.Body.Username = user.Username
			return out, nil
		}
		return d.startSession(ctx, user, in.ip, in.ua)
	})

	Register(h, huma.Operation{
		OperationID: "get-me",
		Method:      http.MethodGet,
		Path:        "/api/v1/auth/me",
		Summary:     "Get the identity and grants of the caller",
		Tags:        []string{"auth"},
	}, OpMeta{}, func(ctx context.Context, _ *struct{}) (*meOutput, error) {
		p, _ := authz.FromContext(ctx)
		out := &meOutput{}
		out.Body.Kind = string(p.Kind)
		out.Body.Label = p.Label
		out.Body.Grants = make([]grantBody, 0, len(p.Grants))
		for _, g := range p.Grants {
			out.Body.Grants = append(out.Body.Grants, grantBody{Scope: string(g.Scope), Kind: string(g.Kind), ID: g.ID})
		}
		if p.Kind == authz.PrincipalFleet && p.ControllerSession {
			// a controller user through the fleet: the account of this instance's user, for its Account page
			if user, err := d.Users.GetByID(ctx, p.UserID); err == nil {
				out.Body.Username = user.Username
				out.Body.TOTPEnabled = &user.TOTPEnabled
			} else {
				d.Log.Warn("me: load the user of the fleet token", "error", err)
			}
		}
		if p.Kind == authz.PrincipalSession {
			user, err := d.Users.GetByID(ctx, p.UserID)
			if err != nil {
				d.Log.Error("me: load user", "error", err)
				return nil, internalError()
			}
			out.Body.Username = user.Username
			out.Body.TOTPEnabled = &user.TOTPEnabled
			st, err := d.loadWizard(ctx)
			if err != nil {
				d.Log.Error("me: load setup wizard state", "error", err)
				return nil, internalError()
			}
			out.Body.SetupWizard = string(st.Status)
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "enroll-totp",
		Method:      http.MethodPost,
		Path:        "/api/v1/auth/totp/enroll",
		Summary:     "Start TOTP enrollment",
		Description: "Returns a new secret. TOTP stays off until the code is confirmed.",
		Tags:        []string{"auth"},
	}, OpMeta{SessionOnly: true}, func(ctx context.Context, _ *struct{}) (*enrollOutput, error) {
		p, _ := authz.FromContext(ctx)
		secret, url, err := d.TOTP.BeginEnroll(ctx, p.UserID, p.Label)
		if errors.Is(err, auth.ErrTOTPAlreadyEnabled) {
			return nil, Err(http.StatusConflict, "totp_already_enabled",
				"TOTP is already enabled.", "Disable TOTP first if you want to enroll a new device.")
		}
		if err != nil {
			d.Log.Error("enroll totp", "error", err)
			return nil, internalError()
		}
		out := &enrollOutput{}
		out.Body.Secret = secret
		out.Body.OTPAuthURL = url
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID:   "confirm-totp",
		Method:        http.MethodPost,
		Path:          "/api/v1/auth/totp/confirm",
		Summary:       "Confirm TOTP enrollment with a code",
		Tags:          []string{"auth"},
		DefaultStatus: http.StatusNoContent,
	}, OpMeta{SessionOnly: true}, func(ctx context.Context, in *codeInput) (*struct{}, error) {
		p, _ := authz.FromContext(ctx)
		done, wait, ok := d.Limiter.Reserve(limitKey(in.ip))
		if !ok {
			return nil, tooManyAttempts(wait)
		}
		failed := false
		defer func() { done(failed) }()
		err := d.TOTP.ConfirmEnroll(ctx, p.UserID, in.Body.Code)
		failed = errors.Is(err, auth.ErrTOTPInvalid) || errors.Is(err, auth.ErrTOTPReplay)
		if err := totpCodeError(err); err != nil {
			return nil, err
		}
		if err != nil {
			d.Log.Error("confirm totp", "error", err)
			return nil, internalError()
		}
		d.record(ctx, p, in.ip, "auth.totp_enabled", "user", p.UserID, nil)
		return nil, nil
	})

	Register(h, huma.Operation{
		OperationID:   "disable-totp",
		Method:        http.MethodPost,
		Path:          "/api/v1/auth/totp/disable",
		Summary:       "Disable TOTP with a current code",
		Tags:          []string{"auth"},
		DefaultStatus: http.StatusNoContent,
	}, OpMeta{SessionOnly: true, FleetSession: true}, func(ctx context.Context, in *codeInput) (*struct{}, error) {
		p, _ := authz.FromContext(ctx)
		done, wait, ok := d.Limiter.Reserve(limitKey(in.ip))
		if !ok {
			return nil, tooManyAttempts(wait)
		}
		failed := false
		defer func() { done(failed) }()
		err := d.TOTP.Disable(ctx, p.UserID, in.Body.Code)
		failed = errors.Is(err, auth.ErrTOTPInvalid) || errors.Is(err, auth.ErrTOTPReplay)
		if err := totpCodeError(err); err != nil {
			return nil, err
		}
		if err != nil {
			d.Log.Error("disable totp", "error", err)
			return nil, internalError()
		}
		d.record(ctx, p, in.ip, "auth.totp_disabled", "user", p.UserID, nil)
		return nil, nil
	})
}

// totpCodeError maps TOTP service errors that the caller can fix to problems; other errors give nil.
func totpCodeError(err error) error {
	switch {
	case errors.Is(err, auth.ErrTOTPInvalid), errors.Is(err, auth.ErrTOTPReplay):
		return Err(http.StatusUnprocessableEntity, "totp_invalid",
			"The TOTP code is wrong or was already used.", "Wait for the next code from your authenticator app and try again.")
	case errors.Is(err, auth.ErrTOTPNotEnrolled):
		return Err(http.StatusConflict, "totp_not_enrolled",
			"TOTP is not set up.", "Start enrollment with POST /api/v1/auth/totp/enroll.")
	}
	return nil
}
