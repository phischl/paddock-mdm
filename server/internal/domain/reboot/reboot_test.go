package reboot

import "testing"

func TestResolve(t *testing.T) {
	org := Settings{Mode: ModeEnforce, NotifyAfterDays: 1, DeadlineDays: 7, MaxDeferrals: 3, DeferralHours: 24}
	tests := []struct {
		name   string
		org    Settings
		groups []Settings
		want   Settings
	}{
		{"no override takes the organization", org, nil, org},
		{"single override replaces the organization", org,
			[]Settings{{Mode: ModeNotify, NotifyAfterDays: 2, DeadlineDays: 14, MaxDeferrals: 1, DeferralHours: 12}},
			Settings{Mode: ModeNotify, NotifyAfterDays: 2, DeadlineDays: 14, MaxDeferrals: 1, DeferralHours: 12}},
		{"least intrusive mode and maxima", org,
			[]Settings{
				{Mode: ModeNotify, NotifyAfterDays: 1, DeadlineDays: 14, MaxDeferrals: 2, DeferralHours: 48},
				{Mode: ModeEnforce, NotifyAfterDays: 0, DeadlineDays: 3, MaxDeferrals: 5, DeferralHours: 24},
			},
			Settings{Mode: ModeNotify, NotifyAfterDays: 1, DeadlineDays: 14, MaxDeferrals: 5, DeferralHours: 48}},
		{"off wins over enforce", org,
			[]Settings{
				{Mode: ModeEnforce, NotifyAfterDays: 1, DeadlineDays: 7, MaxDeferrals: 3, DeferralHours: 24},
				{Mode: ModeOff, NotifyAfterDays: 1, DeadlineDays: 7, MaxDeferrals: 3, DeferralHours: 24},
			},
			Settings{Mode: ModeOff, NotifyAfterDays: 1, DeadlineDays: 7, MaxDeferrals: 3, DeferralHours: 24}},
		{"order does not matter", org,
			[]Settings{
				{Mode: ModeEnforce, NotifyAfterDays: 0, DeadlineDays: 3, MaxDeferrals: 5, DeferralHours: 24},
				{Mode: ModeNotify, NotifyAfterDays: 1, DeadlineDays: 14, MaxDeferrals: 2, DeferralHours: 48},
			},
			Settings{Mode: ModeNotify, NotifyAfterDays: 1, DeadlineDays: 14, MaxDeferrals: 5, DeferralHours: 48}},
		{"an override can turn on what the organization left off", Defaults(),
			[]Settings{{Mode: ModeEnforce, NotifyAfterDays: 1, DeadlineDays: 7, MaxDeferrals: 3, DeferralHours: 24}},
			Settings{Mode: ModeEnforce, NotifyAfterDays: 1, DeadlineDays: 7, MaxDeferrals: 3, DeferralHours: 24}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := Resolve(tc.org, tc.groups); got != tc.want {
				t.Fatalf("Resolve = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestDefaults(t *testing.T) {
	d := Defaults()
	if d.Mode != ModeOff {
		t.Fatalf("default mode = %q, want off", d.Mode)
	}
	if err := d.Validate(); err != nil {
		t.Fatalf("defaults are invalid: %v", err)
	}
}

func TestValidate(t *testing.T) {
	s := Defaults()
	s.DeadlineDays = s.NotifyAfterDays
	if s.Validate() == nil {
		t.Fatal("deadline equal to notify_after_days passed")
	}
	s = Defaults()
	s.Mode = "force"
	if s.Validate() == nil {
		t.Fatal("unknown mode passed")
	}
}
