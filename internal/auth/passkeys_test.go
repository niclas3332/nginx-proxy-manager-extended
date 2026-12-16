package auth

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/descope/virtualwebauthn"
	"github.com/google/uuid"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

func TestPasskeyCeremonies(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		users := NewUsers(s)
		user, err := users.Create(ctx, "admin", testPassword)
		if err != nil {
			t.Fatal(err)
		}
		clock := newClock()
		pk := NewPasskeys(s, users, clock.Now)

		rp := RP{ID: "a.example.test", Origin: "https://a.example.test"}
		vrp := virtualwebauthn.RelyingParty{Name: "npme", ID: rp.ID, Origin: rp.Origin}
		authn := virtualwebauthn.NewAuthenticator()
		cred := virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)

		// register adds cred; loginFlood login ceremonies are started between begin and finish.
		register := func(loginFlood int) Passkey {
			t.Helper()
			id, options, err := pk.BeginRegistration(ctx, rp, user)
			if err != nil {
				t.Fatalf("BeginRegistration: %v", err)
			}
			for range loginFlood {
				if _, _, err := pk.BeginLogin(ctx, rp); err != nil {
					t.Fatal(err)
				}
			}
			opts, err := virtualwebauthn.ParseAttestationOptions(string(options))
			if err != nil {
				t.Fatal(err)
			}
			resp := virtualwebauthn.CreateAttestationResponse(vrp, authn, cred, *opts)
			key, err := pk.FinishRegistration(ctx, rp, user.ID, id, "Laptop", []byte(resp))
			if err != nil {
				t.Fatalf("FinishRegistration: %v", err)
			}
			return key
		}

		key := register(0)
		if key.RPID != "a.example.test" || key.Name != "Laptop" || key.UserID != user.ID {
			t.Fatalf("passkey = %+v", key)
		}
		if list, err := pk.List(ctx, user.ID); err != nil || len(list) != 1 {
			t.Fatalf("List = %v, %v; want 1 passkey", list, err)
		}

		authn.AddCredential(cred)
		handle := uuid.MustParse(user.ID)
		authn.Options.UserHandle = handle[:]
		login := func(rp RP, vrp virtualwebauthn.RelyingParty) (string, []byte) {
			t.Helper()
			id, options, err := pk.BeginLogin(ctx, rp)
			if err != nil {
				t.Fatalf("BeginLogin: %v", err)
			}
			opts, err := virtualwebauthn.ParseAssertionOptions(string(options))
			if err != nil {
				t.Fatal(err)
			}
			return id, []byte(virtualwebauthn.CreateAssertionResponse(vrp, authn, cred, *opts))
		}

		id, body := login(rp, vrp)
		got, gotKey, err := pk.FinishLogin(ctx, rp, id, body)
		if err != nil {
			t.Fatalf("FinishLogin: %v", err)
		}
		if got.Username != "admin" || gotKey.ID != key.ID {
			t.Fatalf("FinishLogin = %+v, %+v", got, gotKey)
		}
		if list, err := pk.List(ctx, user.ID); err != nil || len(list) != 1 || list[0].LastUsedAt == nil {
			t.Fatalf("List after login = %+v, %v; want last_used_at set", list, err)
		}

		// The same ceremony ID again.
		if _, _, err := pk.FinishLogin(ctx, rp, id, body); !errors.Is(err, ErrPasskeyInvalid) {
			t.Fatalf("replay: err = %v, want ErrPasskeyInvalid", err)
		}
		// A registration ceremony used for a login.
		regID, _, err := pk.BeginRegistration(ctx, rp, user)
		if err != nil {
			t.Fatal(err)
		}
		_, body = login(rp, vrp)
		if _, _, err := pk.FinishLogin(ctx, rp, regID, body); !errors.Is(err, ErrPasskeyInvalid) {
			t.Fatalf("registration ceremony: err = %v, want ErrPasskeyInvalid", err)
		}
		// The credential of a.example.test used on b.example.test.
		rpB := RP{ID: "b.example.test", Origin: "https://b.example.test"}
		id, body = login(rpB, virtualwebauthn.RelyingParty{Name: "npme", ID: rpB.ID, Origin: rpB.Origin})
		if _, _, err := pk.FinishLogin(ctx, rpB, id, body); !errors.Is(err, ErrPasskeyInvalid) {
			t.Fatalf("other RP: err = %v, want ErrPasskeyInvalid", err)
		}
		// An expired ceremony.
		id, body = login(rp, vrp)
		clock.Add(6 * time.Minute)
		if _, _, err := pk.FinishLogin(ctx, rp, id, body); !errors.Is(err, ErrPasskeyInvalid) {
			t.Fatalf("expired: err = %v, want ErrPasskeyInvalid", err)
		}

		for _, name := range []string{"", "Laptop\u202e"} {
			if _, err := pk.Rename(ctx, user.ID, key.ID, name); !errors.Is(err, ErrPasskeyName) {
				t.Fatalf("name %q: err = %v, want ErrPasskeyName", name, err)
			}
		}
		if renamed, err := pk.Rename(ctx, user.ID, key.ID, "Phone"); err != nil || renamed.Name != "Phone" {
			t.Fatalf("Rename = %+v, %v", renamed, err)
		}
		if _, err := pk.Delete(ctx, user.ID, key.ID); err != nil {
			t.Fatalf("Delete: %v", err)
		}
		if list, err := pk.List(ctx, user.ID); err != nil || len(list) != 0 {
			t.Fatalf("List after delete = %v, %v", list, err)
		}
		if _, err := pk.Delete(ctx, user.ID, key.ID); !errors.Is(err, ErrPasskeyNotFound) {
			t.Fatalf("second delete: err = %v, want ErrPasskeyNotFound", err)
		}

		// Deleting the user deletes its passkeys.
		register(maxLoginCeremonies + 1) // a flood of login begins does not evict a registration
		if _, err := s.DB.ExecContext(ctx, s.Rebind("DELETE FROM users WHERE id = ?"), user.ID); err != nil {
			t.Fatal(err)
		}
		var n int
		if err := s.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM passkeys").Scan(&n); err != nil || n != 0 {
			t.Fatalf("passkeys after user delete = %d, %v", n, err)
		}
	})
}
