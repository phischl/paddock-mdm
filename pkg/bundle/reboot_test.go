package bundle

import (
	"encoding/json"
	"strings"
	"testing"
)

func validReboot() Reboot {
	return Reboot{Mode: RebootModeEnforce, NotifyAfterDays: 1, DeadlineDays: 7, MaxDeferrals: 3, DeferralHours: 24}
}

func TestValidateReboot(t *testing.T) {
	win := SoftwareWindow{Days: []int{6}, StartMinute: 60, DurationMinutes: 120, Timezone: "Europe/Berlin"}
	tests := []struct {
		name    string
		mutate  func(*Reboot)
		wantErr string
	}{
		{"valid", func(*Reboot) {}, ""},
		{"notify", func(r *Reboot) { r.Mode = RebootModeNotify }, ""},
		{"bounds low", func(r *Reboot) { r.NotifyAfterDays, r.DeadlineDays, r.MaxDeferrals, r.DeferralHours = 0, 1, 0, 1 }, ""},
		{"bounds high", func(r *Reboot) { r.NotifyAfterDays, r.DeadlineDays, r.MaxDeferrals, r.DeferralHours = 30, 60, 10, 72 }, ""},
		{"with window", func(r *Reboot) { r.Windows = []SoftwareWindow{win} }, ""},
		{"mode unknown", func(r *Reboot) { r.Mode = "force" }, "mode"},
		{"mode empty", func(r *Reboot) { r.Mode = "" }, "mode"},
		{"notify negative", func(r *Reboot) { r.NotifyAfterDays = -1 }, "notify_after_days"},
		{"notify too large", func(r *Reboot) { r.NotifyAfterDays = 31; r.DeadlineDays = 60 }, "notify_after_days"},
		{"deadline zero", func(r *Reboot) { r.NotifyAfterDays, r.DeadlineDays = 0, 0 }, "deadline_days"},
		{"deadline too large", func(r *Reboot) { r.DeadlineDays = 61 }, "deadline_days"},
		{"deadline equals notify", func(r *Reboot) { r.NotifyAfterDays, r.DeadlineDays = 7, 7 }, "greater than"},
		{"deadline below notify", func(r *Reboot) { r.NotifyAfterDays, r.DeadlineDays = 8, 7 }, "greater than"},
		{"deferrals negative", func(r *Reboot) { r.MaxDeferrals = -1 }, "max_deferrals"},
		{"deferrals too many", func(r *Reboot) { r.MaxDeferrals = 11 }, "max_deferrals"},
		{"hours zero", func(r *Reboot) { r.DeferralHours = 0 }, "deferral_hours"},
		{"hours too many", func(r *Reboot) { r.DeferralHours = 73 }, "deferral_hours"},
		{"bad window", func(r *Reboot) { r.Windows = []SoftwareWindow{{Days: []int{9}}} }, "windows"},
		{"too many windows", func(r *Reboot) { r.Windows = make([]SoftwareWindow, MaxSoftwareWindows+1) }, "windows"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := validReboot()
			tc.mutate(&r)
			err := ValidateReboot(r)
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("unexpected error: %v", err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Fatalf("error = %v, want it to mention %q", err, tc.wantErr)
			}
		})
	}
}

func TestBundleWithoutRebootHasNoRebootKey(t *testing.T) {
	raw, err := json.Marshal(Bundle{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), `"reboot"`) {
		t.Fatalf("bundle without a reboot policy carries the key: %s", raw)
	}
	raw, err = json.Marshal(Bundle{Reboot: &Reboot{Mode: RebootModeNotify}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"reboot":{"mode":"notify"`) {
		t.Fatalf("bundle with a reboot policy lacks the section: %s", raw)
	}
}
