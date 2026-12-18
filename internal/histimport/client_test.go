package histimport

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// TestWindowKeysWithoutMilliseconds: a collector timestamp without milliseconds (any offset form) falls into exactly
// one of two adjacent windows, like one with milliseconds.
func TestWindowKeysWithoutMilliseconds(t *testing.T) {
	a := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	b, c := a.Add(time.Hour), a.Add(2*time.Hour)
	s1, e1 := windowKeys(a, b)
	s2, e2 := windowKeys(b, c)
	for _, ts := range []string{
		"2026-01-01T01:00:00+01:00", "2026-01-01T01:00:00Z", "2026-01-01T01:00:00-05:00", "2026-01-01T01:00:00.000+01:00",
		"2026-01-01T00:59:59Z", "2026-01-01T00:59:59+01:00", "2026-01-01T00:59:59.999Z",
	} {
		in1, in2 := ts >= s1 && ts <= e1, ts >= s2 && ts <= e2
		if in1 == in2 {
			t.Errorf("%s: first window %v, second window %v", ts, in1, in2)
		}
	}
}

func TestDecodeAnswerTwoDataKeys(t *testing.T) {
	body := `{"status":"success","data":[{"timestamp":"2026-01-01T00:00:00.000Z"}],"data":[{"timestamp":"2026-01-01T00:00:01.000Z"}]}`
	if _, _, err := decodeAnswer(json.NewDecoder(strings.NewReader(body))); err == nil || !strings.Contains(err.Error(), "two data keys") {
		t.Fatalf("err = %v, want two data keys", err)
	}
}
