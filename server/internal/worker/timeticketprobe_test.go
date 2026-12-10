package worker

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/devicecache"
	"github.com/phischl/paddock-mdm/server/internal/principal"
)

type fakeSwitches map[uuid.UUID]app.DMSSettings

func (f fakeSwitches) SwitchState(ctx context.Context) (app.DMSSettings, error) {
	p, _ := principal.From(ctx)
	return f[p.OrganizationID], nil
}

type fakeTickets struct {
	status  map[uuid.UUID]devicecache.TimeTicketStatus
	version int
	keyID   string
	err     error
}

func (f fakeTickets) TimeTicketStatus(_ context.Context, org uuid.UUID) (devicecache.TimeTicketStatus, error) {
	return f.status[org], f.err
}

func (f fakeTickets) TimeTicketKeys(context.Context) (int, string, error) {
	return f.version, f.keyID, f.err
}

// TestTimeTicketProbe: the probe counts organizations with the switch on, finds the oldest ticket, a missing ticket,
// the smallest remaining share of the organization horizon and ladders made with other keys or another spacing; an
// organization whose settings give no ladder never counts as laddered; a Valkey error leaves everything as it was
// (plan M4c.2 decisions 11 and 23, section 6.4).
func TestTimeTicketProbe(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	orgs := []uuid.UUID{f.org}
	for range 2 {
		o := uuid.Must(uuid.NewV7())
		if _, err := f.super.Exec(ctx, "INSERT INTO organization (id, slug, name, status) VALUES ($1, $2, 'W', 'active')", o, "w"+o.String()[24:]); err != nil {
			t.Fatal(err)
		}
		orgs = append(orgs, o)
	}
	a, b, c := orgs[0], orgs[1], orgs[2]
	now := time.Now().Truncate(time.Second)
	prod, dev := devicecache.LadderFor(false, nil), devicecache.LadderFor(true, nil)
	on := func(period int, warn ...int) app.DMSSettings {
		return app.DMSSettings{Enabled: true, PeriodDays: period, WarnDays: warn}
	}
	days := func(d float64) time.Duration { return time.Duration(d * 24 * float64(time.Hour)) }
	st := func(issuedAgo time.Duration, endAhead time.Duration, rs time.Duration) devicecache.TimeTicketStatus {
		s := devicecache.TimeTicketStatus{IssuedAt: now.Add(-issuedAgo), KeyVersion: 3, KeyID: "k1", RungSpacing: rs}
		if endAhead != 0 {
			s.LadderEnd = now.Add(endAhead)
		}
		return s
	}
	type want struct {
		armed, laddered, missing, outdated int
		oldest, ratio                      float64
	}
	cases := []struct {
		name     string
		ladder   devicecache.TicketLadder
		switches fakeSwitches
		status   map[uuid.UUID]devicecache.TimeTicketStatus
		want     want
	}{
		{"two laddered organizations, one unarmed", prod,
			fakeSwitches{a: on(7, 3), b: on(7, 3)},
			map[uuid.UUID]devicecache.TimeTicketStatus{
				a: st(5*time.Minute, days(13), 48*time.Hour), b: st(40*time.Minute, days(3), 48*time.Hour), c: st(time.Hour, days(1), 48*time.Hour)},
			want{armed: 2, laddered: 2, oldest: 2400, ratio: 3.0 / 14}},
		{"the ratio, not the shorter remaining time, decides", prod,
			fakeSwitches{a: on(7, 3), b: on(7, 6)},
			map[uuid.UUID]devicecache.TimeTicketStatus{a: st(time.Minute, days(6), 48*time.Hour), b: st(time.Minute, days(3), 12*time.Hour)},
			want{armed: 2, laddered: 2, oldest: 60, ratio: 3.0 / 7}},
		{"no issued_at", prod,
			fakeSwitches{a: on(7, 3)},
			map[uuid.UUID]devicecache.TimeTicketStatus{a: {KeyVersion: 3, KeyID: "k1", RungSpacing: 48 * time.Hour, LadderEnd: now.Add(days(13))}},
			want{armed: 1, laddered: 1, missing: 1, ratio: 13.0 / 14}},
		{"another ladder key", prod,
			fakeSwitches{a: on(7, 3)},
			map[uuid.UUID]devicecache.TimeTicketStatus{a: {IssuedAt: now, KeyVersion: 3, KeyID: "old", RungSpacing: 48 * time.Hour, LadderEnd: now.Add(days(13))}},
			want{armed: 1, laddered: 1, outdated: 1, ratio: 13.0 / 14}},
		{"another rung spacing", prod,
			fakeSwitches{a: on(7, 3)},
			map[uuid.UUID]devicecache.TimeTicketStatus{a: {IssuedAt: now, KeyVersion: 3, KeyID: "k1", RungSpacing: 24 * time.Hour, LadderEnd: now.Add(days(13))}},
			want{armed: 1, laddered: 1, outdated: 1, ratio: 13.0 / 14}},
		{"a no-ladder organization next to a laddered one", dev,
			fakeSwitches{a: on(2, 1), b: on(8, 3, 1)},
			map[uuid.UUID]devicecache.TimeTicketStatus{a: st(time.Minute, 0, 0), b: st(time.Minute, 7*time.Minute, 2*time.Minute)},
			want{armed: 2, laddered: 1, oldest: 60, ratio: 0.5}},
		{"only no-ladder organizations", dev,
			fakeSwitches{a: on(2, 1)},
			map[uuid.UUID]devicecache.TimeTicketStatus{a: st(time.Minute, 0, 0)},
			want{armed: 1, oldest: 60}},
		{"a laddered organization without a ladder", prod,
			fakeSwitches{a: on(7, 3)},
			map[uuid.UUID]devicecache.TimeTicketStatus{a: {IssuedAt: now.Add(-time.Minute)}},
			want{armed: 1, laddered: 1, oldest: 60}},
		{"no armed organization", prod, fakeSwitches{}, nil, want{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := NewTimeTicketProbe(tc.switches, f.pool, fakeTickets{status: tc.status, version: 3, keyID: "k1"}, tc.ladder)
			p.now = func() time.Time { return now }
			if err := p.Probe(ctx); err != nil {
				t.Fatal(err)
			}
			got := want{
				int(testutil.ToFloat64(metricTicketArmed)), int(testutil.ToFloat64(metricTicketLaddered)),
				int(testutil.ToFloat64(metricTicketMissing)), int(testutil.ToFloat64(metricTicketOutdated)),
				testutil.ToFloat64(metricTicketOldest), testutil.ToFloat64(metricTicketRatio),
			}
			if got.armed != tc.want.armed || got.laddered != tc.want.laddered || got.missing != tc.want.missing ||
				got.outdated != tc.want.outdated || got.oldest != tc.want.oldest || math.Abs(got.ratio-tc.want.ratio) > 1e-9 {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
			if testutil.ToFloat64(metricTicketProbeSuccess) != float64(now.Unix()) {
				t.Fatal("last success not set")
			}
		})
	}

	t.Run("a Valkey error leaves the gauges and the last success", func(t *testing.T) {
		good := NewTimeTicketProbe(fakeSwitches{a: on(7, 3)}, f.pool, fakeTickets{
			status: map[uuid.UUID]devicecache.TimeTicketStatus{a: st(5*time.Minute, days(13), 48*time.Hour)}, version: 3, keyID: "k1"}, prod)
		good.now = func() time.Time { return now }
		if err := good.Probe(ctx); err != nil {
			t.Fatal(err)
		}
		failing := NewTimeTicketProbe(fakeSwitches{a: on(7, 3), b: on(7, 3)}, f.pool, fakeTickets{err: errors.New("connection refused")}, prod)
		failing.now = func() time.Time { return now.Add(time.Hour) }
		if err := failing.Probe(ctx); err == nil {
			t.Fatal("error not returned")
		}
		if testutil.ToFloat64(metricTicketArmed) != 1 || testutil.ToFloat64(metricTicketOldest) != 300 ||
			testutil.ToFloat64(metricTicketProbeSuccess) != float64(now.Unix()) {
			t.Fatal("gauges or last success changed after an error")
		}
	})
}
