package desktop_test

import (
	"testing"

	"github.com/phischl/paddock-mdm/pkg/bundle"
	"github.com/phischl/paddock-mdm/server/internal/domain/desktop"
)

func minutes(n int) *int { return &n }

func TestResolve(t *testing.T) {
	on := func(mod func(*desktop.Settings)) desktop.Settings {
		s := desktop.Settings{Enabled: true}
		mod(&s)
		return s
	}
	tests := []struct {
		name   string
		org    desktop.Settings
		groups []desktop.Settings
		want   *bundle.Desktop
	}{
		{name: "no row", org: desktop.Defaults()},
		{name: "disabled rows count for nothing",
			org:    desktop.Settings{IdleLockMinutes: minutes(5), DisableAutomount: true},
			groups: []desktop.Settings{{IdleLockMinutes: minutes(1), HideUserList: true}}},
		{name: "organization only",
			org:  on(func(s *desktop.Settings) { s.IdleLockMinutes = minutes(15); s.LockOnSuspend = true }),
			want: &bundle.Desktop{IdleLockSeconds: 900, LockOnSuspend: true}},
		{name: "the smallest idle lock wins",
			org: on(func(s *desktop.Settings) { s.IdleLockMinutes = minutes(15) }),
			groups: []desktop.Settings{
				on(func(s *desktop.Settings) { s.IdleLockMinutes = minutes(5) }),
				on(func(s *desktop.Settings) {}),
			},
			want: &bundle.Desktop{IdleLockSeconds: 300}},
		{name: "a group can lower the idle lock only, never raise it",
			org:    on(func(s *desktop.Settings) { s.IdleLockMinutes = minutes(5) }),
			groups: []desktop.Settings{on(func(s *desktop.Settings) { s.IdleLockMinutes = minutes(30) })},
			want:   &bundle.Desktop{IdleLockSeconds: 300}},
		{name: "a boolean of one group applies",
			org:    on(func(s *desktop.Settings) { s.IdleLockMinutes = minutes(10) }),
			groups: []desktop.Settings{on(func(s *desktop.Settings) { s.DisableAutomount = true; s.DisableTelemetry = true })},
			want:   &bundle.Desktop{IdleLockSeconds: 600, DisableAutomount: true, DisableTelemetry: true}},
		{name: "a group row enables the section without the organization",
			groups: []desktop.Settings{on(func(s *desktop.Settings) {
				s.HideUserList = true
				s.RemovableMediaReadOnly = true
				s.DisableLocation = true
				s.HideLockScreenNotifications = true
			})},
			want: &bundle.Desktop{HideUserList: true, RemovableMediaReadOnly: true, DisableLocation: true,
				HideLockScreenNotifications: true}},
		{name: "enabled but nothing set renders an empty section",
			org:  on(func(*desktop.Settings) {}),
			want: &bundle.Desktop{}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := desktop.Resolve(tc.org, tc.groups)
			switch {
			case tc.want == nil && got != nil:
				t.Fatalf("got %+v, want no section", got)
			case tc.want != nil && (got == nil || *got != *tc.want):
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestValidate(t *testing.T) {
	for _, tc := range []struct {
		minutes *int
		ok      bool
	}{{nil, true}, {minutes(1), true}, {minutes(60), true}, {minutes(0), false}, {minutes(61), false}, {minutes(-5), false}} {
		err := desktop.Settings{IdleLockMinutes: tc.minutes}.Validate()
		if (err == nil) != tc.ok {
			t.Errorf("idle_lock_minutes %v: error %v, want ok=%v", tc.minutes, err, tc.ok)
		}
	}
}
