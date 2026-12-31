package bundle

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestValidateDesktop(t *testing.T) {
	tests := []struct {
		name    string
		d       Desktop
		wantErr string
	}{
		{"nothing managed", Desktop{}, ""},
		{"only restrictions", Desktop{DisableAutomount: true, HideUserList: true}, ""},
		{"lowest", Desktop{IdleLockSeconds: 60}, ""},
		{"highest", Desktop{IdleLockSeconds: 3600}, ""},
		{"below the range", Desktop{IdleLockSeconds: 30}, "idle_lock_seconds"},
		{"above the range", Desktop{IdleLockSeconds: 3660}, "idle_lock_seconds"},
		{"negative", Desktop{IdleLockSeconds: -60}, "idle_lock_seconds"},
		{"not whole minutes", Desktop{IdleLockSeconds: 90}, "whole number of minutes"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateDesktop(tc.d)
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("unexpected error: %v", err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Fatalf("error %v, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}

// TestDesktopJSONNames pins the wire names the agent reconciler reads; false values and an unset idle lock are
// omitted.
func TestDesktopJSONNames(t *testing.T) {
	out, err := json.Marshal(Desktop{IdleLockSeconds: 300, LockOnSuspend: true, HideLockScreenNotifications: true,
		DisableAutomount: true, RemovableMediaReadOnly: true, DisableLocation: true, DisableTelemetry: true, HideUserList: true})
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"idle_lock_seconds":300,"lock_on_suspend":true,"hide_lock_screen_notifications":true,` +
		`"disable_automount":true,"removable_media_read_only":true,"disable_location":true,"disable_telemetry":true,` +
		`"hide_user_list":true}`
	if string(out) != want {
		t.Fatalf("got %s, want %s", out, want)
	}
	if out, _ := json.Marshal(Desktop{}); string(out) != "{}" {
		t.Fatalf("empty section: %s", out)
	}
}
