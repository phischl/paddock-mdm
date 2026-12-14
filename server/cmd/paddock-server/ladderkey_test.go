package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/phischl/paddock-mdm/server/internal/config"
)

// TestLoadLadderKeyring (plan M4c.2 decisions 15 and 25): every unusable key file gives no keyring, one error line with
// its reason and never the content, and the gauge 0; one or two keys load and set the gauge to 1. The cases run in
// order because the gauge and the default logger are process-wide.
func TestLoadLadderKeyring(t *testing.T) {
	token := func() string {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(b)
	}
	dir := t.TempDir()
	file := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	malformed := "secret-material-that-is-not-a-key"
	k1, k2 := token(), token()
	prev := slog.Default()
	t.Cleanup(func() { slog.SetDefault(prev) })
	for _, c := range []struct {
		name, path, reason string
		keys               int
	}{
		{"unset", "", "unset", 0},
		{"missing", filepath.Join(dir, "missing"), "unreadable", 0},
		{"empty", file("empty", "\n"), "empty", 0},
		{"malformed", file("malformed", malformed), "malformed", 0},
		{"one key", file("one", k1+"\n"), "", 1},
		{"two keys", file("two", k2+"\n"+k1+"\n"), "", 2},
	} {
		var buf bytes.Buffer
		slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
		env := map[string]string{}
		if c.path != "" {
			env[ladderKeyFile] = c.path
		}
		k := loadLadderKeyring(context.Background(), config.NewLoaderFrom(env))
		out := buf.String()
		gauge := testutil.ToFloat64(metricLadderEnabled)
		if c.keys == 0 {
			if k != nil || gauge != 0 {
				t.Errorf("%s: keyring %v, gauge %v", c.name, k != nil, gauge)
			}
			if strings.Count(out, "\n") != 1 || !strings.Contains(out, "level=ERROR") ||
				!strings.Contains(out, "time-ticket ladder key unavailable; the ladder is off") || !strings.Contains(out, "reason="+c.reason) {
				t.Errorf("%s: log %q", c.name, out)
			}
			if strings.Contains(out, malformed) || strings.Contains(out, "secret-material") {
				t.Errorf("%s: the log contains the file content", c.name)
			}
			continue
		}
		if k == nil || k.Keys() != c.keys || gauge != 1 {
			t.Errorf("%s: keyring %v, gauge %v", c.name, k, gauge)
			continue
		}
		if strings.Contains(out, k1) || strings.Contains(out, k2) || !strings.Contains(out, "kid="+k.KeyID()) {
			t.Errorf("%s: log %q", c.name, out)
		}
	}
}
