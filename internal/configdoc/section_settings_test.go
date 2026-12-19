package configdoc

import "testing"

// An S3/SFTP remote target without a secret in the document warns unless npme keeps a stored one for the same server.
func TestBackupRemoteSecretMissing(t *testing.T) {
	s3 := func(endpoint string, extra ...string) map[string]any {
		r := map[string]any{"type": "s3", "endpoint": endpoint, "access_key_id": "AKEXAMPLE", "bucket": "b"}
		for i := 0; i+1 < len(extra); i += 2 {
			r[extra[i]] = extra[i+1]
		}
		return map[string]any{"settings": map[string]any{"remote": r}}
	}
	cur := func(remote map[string]any, set bool) map[string]any {
		return map[string]any{"settings": remote["settings"], "remote_secrets": map[string]any{"secret_key_set": set}}
	}
	off := map[string]any{"settings": map[string]any{"remote": map[string]any{"type": "off"}}}
	for _, tc := range []struct {
		name     string
		cur, doc map[string]any
		warn     bool
	}{
		{"fresh instance", cur(off, false), s3("s3.example.com"), true},
		{"secret in document", cur(off, false), s3("s3.example.com", "secret_key", "fake-secret"), false},
		{"stored for the same server", cur(s3("s3.example.com"), true), s3("s3.example.com"), false},
		{"server changes", cur(s3("s3.example.com"), true), s3("s3.example.test"), true},
		{"remote absent", cur(off, false), map[string]any{"settings": map[string]any{"keep": 7}}, false},
		{"sftp without password", cur(off, false), map[string]any{"settings": map[string]any{"remote": map[string]any{"type": "sftp", "host": "backup.example.com", "user": "npme"}}}, true},
	} {
		if got := backupRemoteSecretMissing(tc.cur, tc.doc) != ""; got != tc.warn {
			t.Errorf("%s: warn = %v, want %v", tc.name, got, tc.warn)
		}
	}
}
