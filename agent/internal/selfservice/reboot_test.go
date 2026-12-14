package selfservice

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/phischl/paddock-mdm/agent/internal/reboot"
	"github.com/phischl/paddock-mdm/agent/internal/reconcile/fakesys"
)

type fakeReboot struct {
	view    reboot.View
	err     error
	defered int
}

func (r *fakeReboot) View() reboot.View { return r.view }

func (r *fakeReboot) Defer(context.Context) (reboot.View, error) {
	if r.err != nil {
		return reboot.View{}, r.err
	}
	r.defered++
	r.view.DeferralsUsed++
	return r.view, nil
}

func rebootFixture(t *testing.T) (*fixture, *fakeReboot) {
	t.Helper()
	f := newFixture(t)
	f.sys.Sessions = []fakesys.Session{{ID: "2", UID: carol, User: "carol", Class: "user", Type: "wayland", State: "active"},
		{ID: "c1", UID: 120, User: "gdm", Class: "greeter", Type: "wayland", State: "active"}}
	r := &fakeReboot{view: reboot.View{State: reboot.StateScheduled, PendingSince: f.now, DueAt: &f.now, MaxDeferrals: 3, DeferralHours: 24, CanDefer: true}}
	f.svc.SetReboot(r)
	return f, r
}

// TestRebootNothingPending: the endpoint answers {"state":"none"}, also before a bundle is applied and without a
// manager.
func TestRebootNothingPending(t *testing.T) {
	f := newFixture(t)
	if code, body := f.call(t, carol, http.MethodGet, "/v1/reboot"); code != http.StatusOK || body["state"] != "none" || len(body) != 1 {
		t.Fatalf("without a manager: %d %v", code, body)
	}
	f.svc.SetReboot(&fakeReboot{view: reboot.View{State: reboot.StateNone}})
	if code, body := f.call(t, carol, http.MethodGet, "/v1/reboot"); code != http.StatusOK || body["state"] != "none" || len(body) != 1 {
		t.Fatalf("none: %d %v", code, body)
	}
}

func TestRebootScheduledView(t *testing.T) {
	f, _ := rebootFixture(t)
	code, body := f.call(t, carol, http.MethodGet, "/v1/reboot")
	if code != http.StatusOK || body["state"] != "scheduled" || body["can_defer"] != true || body["max_deferrals"] != float64(3) ||
		body["deferral_hours"] != float64(24) {
		t.Fatalf("%d %v", code, body)
	}
}

func TestRebootDefer(t *testing.T) {
	f, r := rebootFixture(t)
	code, body := f.call(t, carol, http.MethodPost, "/v1/reboot/defer")
	if code != http.StatusOK || r.defered != 1 || body["deferrals_used"] != float64(1) {
		t.Fatalf("%d %v", code, body)
	}
	for _, key := range []string{"uid", "user"} {
		if _, ok := body[key]; ok {
			t.Errorf("the answer names %s", key)
		}
	}
}

// TestRebootDeferNeedsASession: a UID without a logind session of class user, a greeter included, is refused.
func TestRebootDeferNeedsASession(t *testing.T) {
	f, r := rebootFixture(t)
	for _, uid := range []int{alice, 120, root} {
		if code, body := f.call(t, uid, http.MethodPost, "/v1/reboot/defer"); code != http.StatusForbidden || body["code"] != "forbidden" {
			t.Errorf("uid %d: %d %v", uid, code, body)
		}
	}
	if r.defered != 0 {
		t.Fatal("deferred without a session")
	}
	if code, body := f.call(t, -2, http.MethodPost, "/v1/reboot/defer"); code != http.StatusForbidden || body["code"] != CodeUnauthenticated {
		t.Errorf("no peer credentials: %d %v", code, body)
	}
}

func TestRebootDeferRefusals(t *testing.T) {
	f, r := rebootFixture(t)
	r.err = reboot.ErrNotScheduled
	if code, body := f.call(t, carol, http.MethodPost, "/v1/reboot/defer"); code != http.StatusConflict || body["code"] != "not_scheduled" {
		t.Errorf("not scheduled: %d %v", code, body)
	}
	r.err = reboot.ErrNoDeferralsLeft
	if code, body := f.call(t, carol, http.MethodPost, "/v1/reboot/defer"); code != http.StatusConflict || body["code"] != "no_deferrals_left" {
		t.Errorf("no deferrals left: %d %v", code, body)
	}
	f2 := newFixture(t)
	f2.sys.Sessions = f.sys.Sessions
	if code, body := f2.call(t, carol, http.MethodPost, "/v1/reboot/defer"); code != http.StatusConflict || body["code"] != "not_scheduled" {
		t.Errorf("without a manager: %d %v", code, body)
	}
}

// TestRebootDeferWithoutSelfServiceBundle: a bundle with a reboot section and no software section still answers.
func TestRebootDeferWithoutSelfServiceBundle(t *testing.T) {
	f, r := rebootFixture(t)
	f.svc.SetBundle(nil, nil)
	f.now = f.now.Add(time.Minute)
	if code, _ := f.call(t, carol, http.MethodPost, "/v1/reboot/defer"); code != http.StatusOK || r.defered != 1 {
		t.Fatalf("%d", code)
	}
}
