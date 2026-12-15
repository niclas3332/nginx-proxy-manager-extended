package auth

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

const testPassword = "correct horse battery"

var codeFormat = regexp.MustCompile(`^[2-9A-HJ-NP-Z]{4}-[2-9A-HJ-NP-Z]{4}-[2-9A-HJ-NP-Z]{4}$`)

func newSetup(s *store.Store) (*Users, *Setup) {
	u := NewUsers(s)
	return u, NewSetup(s, u)
}

func TestUsernameLowercasedAndUnique(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		u := NewUsers(s)
		user, err := u.Create(ctx, "Admin", testPassword)
		if err != nil {
			t.Fatal(err)
		}
		if user.Username != "admin" {
			t.Fatalf("username = %q, want admin", user.Username)
		}
		got, hash, err := u.GetByUsername(ctx, "admin")
		if err != nil || got.ID != user.ID || hash == "" {
			t.Fatalf("GetByUsername: %+v %q %v", got, hash, err)
		}
		if _, err := u.Create(ctx, "ADMIN", testPassword); !errors.Is(err, ErrUsernameTaken) {
			t.Fatalf("err = %v, want ErrUsernameTaken", err)
		}
	})
}

func TestClaimFlow(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		_, st := newSetup(s)
		code, err := st.RotateCode(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if !codeFormat.MatchString(code) {
			t.Fatalf("code %q has wrong format", code)
		}
		raw := strings.ToLower(strings.ReplaceAll(code, "-", ""))
		user, err := st.Claim(ctx, raw, "Root", testPassword)
		if err != nil {
			t.Fatal(err)
		}
		if user.Username != "root" {
			t.Fatalf("username = %q", user.Username)
		}
		if _, err := st.Claim(ctx, raw, "other", testPassword); !errors.Is(err, ErrAlreadyClaimed) {
			t.Fatalf("second claim err = %v, want ErrAlreadyClaimed", err)
		}
		if _, err := st.RotateCode(ctx); !errors.Is(err, ErrAlreadyClaimed) {
			t.Fatalf("rotate after claim err = %v, want ErrAlreadyClaimed", err)
		}
	})
}

func TestClaimWrongCode(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		u, st := newSetup(s)
		if _, err := st.RotateCode(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := st.Claim(ctx, "AAAA-AAAA-AAAA", "root", testPassword); !errors.Is(err, ErrInvalidSetupCode) {
			t.Fatalf("err = %v, want ErrInvalidSetupCode", err)
		}
		n, err := u.Count(ctx)
		if err != nil || n != 0 {
			t.Fatalf("count = %d, err = %v", n, err)
		}
	})
}

func TestClaimShortPassword(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		_, st := newSetup(s)
		code, err := st.RotateCode(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.Claim(ctx, code, "root", "12345678901"); !errors.Is(err, ErrPasswordTooShort) {
			t.Fatalf("err = %v, want ErrPasswordTooShort", err)
		}
	})
}

func TestParallelClaimOnlyOneWins(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		u, st := newSetup(s)
		code, err := st.RotateCode(ctx)
		if err != nil {
			t.Fatal(err)
		}
		const n = 10
		var (
			wg   sync.WaitGroup
			mu   sync.Mutex
			wins int
		)
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, err := st.Claim(ctx, code, "root", testPassword)
				mu.Lock()
				defer mu.Unlock()
				if err == nil {
					wins++
				} else if !errors.Is(err, ErrAlreadyClaimed) && !errors.Is(err, ErrInvalidSetupCode) {
					t.Errorf("unexpected error: %v", err)
				}
			}()
		}
		wg.Wait()
		if wins != 1 {
			t.Fatalf("wins = %d, want 1", wins)
		}
		if c, _ := u.Count(ctx); c != 1 {
			t.Fatalf("user count = %d, want 1", c)
		}
	})
}
