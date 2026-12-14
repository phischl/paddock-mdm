package system

import (
	"regexp"
	"slices"
	"testing"
)

// serverVersion mirrors agentrelease.ValidateVersion, which a test outside server/ cannot import.
var serverVersion = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)

// TestVersionUnique (PDK-1202): releases derived in the same second by parallel VM runs differ, and each is a version
// the server accepts.
func TestVersionUnique(t *testing.T) {
	seen := map[string]bool{}
	for range 200 {
		v := version(4, "installed")
		if seen[v] {
			t.Fatalf("version %s derived twice", v)
		}
		seen[v] = true
		if len(v) > 64 || !serverVersion.MatchString(v) {
			t.Fatalf("version %s is not a valid release version", v)
		}
	}
}

// TestWithBackup (PDK-018): a restart keeps the backup overlay of a stack that runs with it, unless BACKUP is set
// explicitly.
func TestWithBackup(t *testing.T) {
	backup := []string{"/r/deploy/compose/compose.yaml", "/r/deploy/compose/compose.backup.yaml", "/r/deploy/compose/compose.backup.dev.yaml"}
	plain := []string{"/r/deploy/compose/compose.yaml", "/r/deploy/compose/compose.dev.yaml"}
	env := func(vars map[string]string) func(string) string { return func(k string) string { return vars[k] } }
	for _, tt := range []struct {
		name  string
		args  []string
		env   map[string]string
		files []string
		want  []string
	}{
		{"backup stack", []string{"up"}, nil, backup, []string{"up", "BACKUP=1"}},
		{"plain stack", []string{"down"}, nil, plain, []string{"down"}},
		{"not running", []string{"up"}, nil, nil, []string{"up"}},
		{"BACKUP in the environment", []string{"up"}, map[string]string{"BACKUP": "1"}, backup, []string{"up"}},
		{"BACKUP from make system-test", []string{"down"}, map[string]string{"MAKEFLAGS": "--no-print-directory -- BACKUP=1 VM=all"}, backup, []string{"down"}},
		{"BACKUP in the arguments", []string{"up", "BACKUP="}, nil, backup, []string{"up", "BACKUP="}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := withBackup(tt.args, env(tt.env), tt.files); !slices.Equal(got, tt.want) {
				t.Fatalf("withBackup(%v) = %v, want %v", tt.args, got, tt.want)
			}
		})
	}
}
