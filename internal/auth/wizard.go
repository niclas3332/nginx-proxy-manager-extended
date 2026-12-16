package auth

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

// WizardStatus is the state of the setup wizard.
type WizardStatus string

const (
	WizardInProgress WizardStatus = "in_progress"
	WizardCompleted  WizardStatus = "completed"
	WizardSkipped    WizardStatus = "skipped"

	// WizardKey is the kv key of the stored wizard state.
	WizardKey = "setup.wizard"
)

// kvUpsert is the SQL of store.KVSet, for use inside a transaction.
const kvUpsert = "INSERT INTO kv (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value"

// WizardState is the stored state of the setup wizard. Domain and CertificateID are what the user chose in the
// wizard; the live facts (admin host, certificate status) are read from their own tables.
type WizardState struct {
	Status        WizardStatus `json:"status"`
	Domain        string       `json:"domain"`
	CertificateID string       `json:"certificate_id"`
	UpdatedAt     int64        `json:"updated_at"` // unix ms UTC
}

// ValidWizardStatus reports whether s is one of the three states.
func ValidWizardStatus(s WizardStatus) bool {
	return s == WizardInProgress || s == WizardCompleted || s == WizardSkipped
}

// LoadWizard returns the stored wizard state. A missing key means completed: instances claimed before the wizard
// existed are never sent into it. An unreadable stored value returns completed and an error, so a broken value
// never traps the admin in the wizard. A database error returns the zero state (empty Status) and the error.
func LoadWizard(ctx context.Context, s *store.Store) (WizardState, error) {
	v, ok, err := s.KVGet(ctx, WizardKey)
	if err != nil {
		return WizardState{}, err
	}
	if !ok {
		return WizardState{Status: WizardCompleted}, nil
	}
	var st WizardState
	if err := json.Unmarshal([]byte(v), &st); err != nil || !ValidWizardStatus(st.Status) {
		return WizardState{Status: WizardCompleted}, fmt.Errorf("stored %s is not readable; using completed", WizardKey)
	}
	return st, nil
}

// SaveWizard stores the wizard state. UpdatedAt is set to the current time when it is zero.
func SaveWizard(ctx context.Context, s *store.Store, st WizardState) error {
	v, err := wizardValue(st)
	if err != nil {
		return err
	}
	return s.KVSet(ctx, WizardKey, v)
}

func wizardValue(st WizardState) (string, error) {
	if !ValidWizardStatus(st.Status) {
		return "", fmt.Errorf("invalid wizard status %q", st.Status)
	}
	if st.UpdatedAt == 0 {
		st.UpdatedAt = time.Now().UTC().UnixMilli()
	}
	b, err := json.Marshal(st)
	return string(b), err
}
