package devicecache_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	vk "github.com/valkey-io/valkey-go"

	"github.com/phischl/paddock-mdm/pkg/dsse"
	"github.com/phischl/paddock-mdm/pkg/timeticket"
	"github.com/phischl/paddock-mdm/server/internal/devicecache"
	"github.com/phischl/paddock-mdm/server/internal/testsupport/valkeytest"
)

func ladderToken(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func keyring(t *testing.T, content string) *devicecache.LadderKeyring {
	t.Helper()
	k, err := devicecache.ParseLadderKeyring(content)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// ladderEnv is one test's Valkey with the role users, a signing key and a production ladder.
type ladderEnv struct {
	ctx               context.Context
	admin, gwClient   vk.Client
	compiler, gateway *devicecache.Cache
	priv              ed25519.PrivateKey
	l                 devicecache.TicketLadder
}

func newLadderEnv(t *testing.T) *ladderEnv {
	t.Helper()
	srv := valkeytest.StartACL(t)
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	gw := srv.Client(t, "gateway")
	return &ladderEnv{ctx: context.Background(), admin: srv.Client(t, "acceptance"), gwClient: gw,
		compiler: devicecache.New(srv.Client(t, "compiler")), gateway: devicecache.New(gw), priv: priv,
		l: devicecache.LadderFor(false, keyring(t, ladderToken(t)))}
}

func (e *ladderEnv) ticket(t *testing.T, org uuid.UUID, at time.Time) []byte {
	t.Helper()
	payload, err := timeticket.Encode(timeticket.Ticket{OrganizationID: org.String(), IssuedAt: at})
	if err != nil {
		t.Fatal(err)
	}
	env, err := dsse.New(timeticket.PayloadType, payload, dsse.SignEd25519(e.priv, "time-ticket:v1", timeticket.PayloadType, payload)).Encode()
	if err != nil {
		t.Fatal(err)
	}
	return env
}

// valkeyNow reads Valkey's clock (the acceptance user has no TIME).
func (e *ladderEnv) valkeyNow(t *testing.T) time.Time {
	t.Helper()
	parts, err := e.gwClient.Do(e.ctx, e.gwClient.B().Time().Build()).AsStrSlice()
	if err != nil {
		t.Fatal(err)
	}
	s, _ := strconv.ParseInt(parts[0], 10, 64)
	us, _ := strconv.ParseInt(parts[1], 10, 64)
	return time.Unix(s, us*1000)
}

// write stores rungs (slot → issued_at) for org with the compiler user.
func (e *ladderEnv) write(t *testing.T, org uuid.UUID, l devicecache.TicketLadder, rungs map[time.Time]time.Time) {
	t.Helper()
	slots := map[time.Time][]byte{}
	var end time.Time
	for slot, at := range rungs {
		slots[slot] = e.ticket(t, org, at)
		if slot.After(end) {
			end = slot
		}
	}
	if err := e.compiler.WriteTicketLadder(e.ctx, org, l, devicecache.LadderWrite{KeyVersion: 1, RungSpacing: 2 * 24 * time.Hour,
		Slots: slots, End: end, MetaExpiry: time.Now().Add(devicecache.LadderHorizon)}); err != nil {
		t.Fatal(err)
	}
}

func (e *ladderEnv) putRegular(t *testing.T, org uuid.UUID, at time.Time) []byte {
	t.Helper()
	env := e.ticket(t, org, at)
	if err := e.compiler.PutTimeTicket(e.ctx, org, env, at, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	return env
}

func issuedAt(t *testing.T, env []byte) time.Time {
	t.Helper()
	_, payload, err := dsse.Decode(env)
	if err != nil {
		t.Fatal(err)
	}
	var tk timeticket.Ticket
	if err := json.Unmarshal(payload, &tk); err != nil {
		t.Fatal(err)
	}
	return tk.IssuedAt
}

// TestTicketLadderGrid (plan M4c.2 decision 3): slots are Unix-epoch multiples of the grid; the organization horizon
// decides how many are wanted.
func TestTicketLadderGrid(t *testing.T) {
	now := time.Date(2026, 12, 9, 19, 47, 13, 0, time.UTC)
	l := devicecache.LadderFor(false, nil)
	w := l.Wanted(now, l.Horizon)
	if len(w) != 57 || !w[0].Equal(l.Slot(now)) || w[0].After(now) {
		t.Fatalf("production: %d slots, first %v", len(w), w[0])
	}
	for i, s := range w {
		if s.Unix()%21600 != 0 || (i > 0 && s.Sub(w[i-1]) != 6*time.Hour) {
			t.Fatalf("slot %d = %v", i, s)
		}
	}
	if n := len(l.Wanted(now, l.OrgHorizon(12*time.Hour))); n != 15 {
		t.Fatalf("OrgHorizon(12h): %d slots, want 15", n)
	}
	d := devicecache.LadderFor(true, nil)
	dw := d.Wanted(now, d.Horizon)
	if len(dw) != 61 || dw[1].Sub(dw[0]) != time.Minute || dw[0].Unix()%60 != 0 {
		t.Fatalf("development: %d slots", len(dw))
	}
	if n := len(d.Wanted(now, d.OrgHorizon(time.Minute))); n != 8 {
		t.Fatalf("development OrgHorizon(1m): %d slots, want 8", n)
	}
	var zero devicecache.TicketLadder
	if !zero.Slot(now).Equal(l.Slot(now)) || len(zero.Wanted(now, l.Horizon)) != 57 || zero.OrgHorizon(30*24*time.Hour) != l.Horizon {
		t.Fatal("a zero TicketLadder is not the production grid")
	}
	spacing := 84 * time.Hour
	for _, slot := range w {
		r := devicecache.RungAt(slot, spacing)
		if r.Unix()%302400 != 0 || r.After(slot) || slot.Sub(r) >= spacing {
			t.Fatalf("RungAt(%v, 3.5d) = %v", slot, r)
		}
	}
	if r := devicecache.RungAt(time.Unix(302400*5000+7, 0), spacing); r.Unix() != 302400*5000 || r.Equal(time.Unix(302400*5000+7, 0).Truncate(spacing)) {
		t.Fatalf("RungAt uses the year-1 grid: %v", r)
	}
}

// TestRungSpacing (plan M4c.2 decision 23): the spacing and the organization horizon per settings; a ladder never
// holds more than 8 distinct rungs.
func TestRungSpacing(t *testing.T) {
	prod, dev := devicecache.LadderFor(false, nil), devicecache.LadderFor(true, nil)
	h := time.Hour
	for _, c := range []struct {
		l               devicecache.TicketLadder
		period          int
		warn            []int
		spacing, orgHor time.Duration
		ok              bool
	}{
		{prod, 7, []int{3}, 48 * h, 336 * h, true},
		{prod, 30, []int{3, 1}, 168 * h, 336 * h, true},
		{prod, 30, []int{1}, 168 * h, 336 * h, true},
		{prod, 7, []int{6}, 12 * h, 84 * h, true},
		{prod, 7, nil, 84 * h, 336 * h, true},
		{prod, 365, []int{364}, 12 * h, 84 * h, true},
		{prod, 365, nil, 168 * h, 336 * h, true},
		{dev, 8, []int{3, 1}, 2 * time.Minute, 14 * time.Minute, true},
		{dev, 4, []int{1}, time.Minute, 7 * time.Minute, true},
		{dev, 3, []int{1}, time.Minute, 7 * time.Minute, true},
		{dev, 2, []int{1}, 0, 0, false},
		{dev, 1, nil, 0, 0, false},
	} {
		s, ok := c.l.RungSpacing(c.period, c.warn)
		if ok != c.ok {
			t.Errorf("(%d, %v): ok %v, want %v", c.period, c.warn, ok, c.ok)
			continue
		}
		if !ok {
			continue
		}
		hor := c.l.OrgHorizon(s)
		if s != c.spacing || hor != c.orgHor {
			t.Errorf("(%d, %v) = %v, %v; want %v, %v", c.period, c.warn, s, hor, c.spacing, c.orgHor)
		}
		if n := (hor+s-1)/s + 1; n > 8 {
			t.Errorf("(%d, %v): %d distinct rungs", c.period, c.warn, n)
		}
	}
}

// TestTimeTicketSelection (plan M4c.2 decision 7): the gateway serves the newer of the regular ticket and the due
// rung, the regular ticket on a tie, and rejects a rung that does not fit its slot.
func TestTimeTicketSelection(t *testing.T) {
	e := newLadderEnv(t)
	v := e.valkeyNow(t)
	x := e.l.Slot(v)
	h := time.Hour
	for _, c := range []struct {
		name    string
		regular time.Time // zero: none; Unix 1: unparseable
		rung    time.Time // zero: no ladder; Unix 1: unparseable
		want    devicecache.TicketSource
		served  string // "regular", "rung", "raw" or ""
		problem devicecache.LadderProblem
	}{
		{"rung newer", x.Add(-h), x, devicecache.TicketRung, "rung", ""},
		{"regular newer", x.Add(-h), x.Add(-48 * h), devicecache.TicketIssued, "regular", ""},
		{"equal", x, x, devicecache.TicketIssued, "regular", ""},
		{"no ladder", x.Add(-h), time.Time{}, devicecache.TicketIssued, "regular", ""},
		{"no regular", time.Time{}, x, devicecache.TicketRung, "rung", ""},
		{"neither", time.Time{}, time.Time{}, devicecache.TicketNone, "", ""},
		{"unparseable rung", x.Add(-h), time.Unix(1, 0), devicecache.TicketIssued, "regular", devicecache.LadderInvalid},
		{"both unparseable", time.Unix(1, 0), time.Unix(1, 0), devicecache.TicketIssued, "raw", devicecache.LadderInvalid},
		{"copy of an earlier rung", x.Add(-49 * h), x.Add(-48 * h), devicecache.TicketRung, "rung", ""},
		{"rung after its slot", x.Add(-49 * h), x.Add(6 * h), devicecache.TicketIssued, "regular", devicecache.LadderInvalid},
		{"rung Horizon/2 before", x.Add(-200 * h), x.Add(-168 * h), devicecache.TicketIssued, "regular", devicecache.LadderInvalid},
		{"rung off the grid", x.Add(-49 * h), x.Add(-time.Second), devicecache.TicketIssued, "regular", devicecache.LadderInvalid},
	} {
		t.Run(c.name, func(t *testing.T) {
			org := uuid.New()
			var regular []byte
			switch {
			case c.regular.Unix() == 1:
				regular = []byte("not an envelope")
				if err := e.compiler.PutTimeTicket(e.ctx, org, regular, x, time.Now().Add(h)); err != nil {
					t.Fatal(err)
				}
			case !c.regular.IsZero():
				regular = e.putRegular(t, org, c.regular)
			}
			var rung []byte
			switch {
			case c.rung.Unix() == 1:
				rung = []byte("not an envelope")
				if err := e.compiler.WriteTicketLadder(e.ctx, org, e.l, devicecache.LadderWrite{KeyVersion: 1, RungSpacing: 6 * h,
					Slots: map[time.Time][]byte{x: rung}, End: x, MetaExpiry: time.Now().Add(h)}); err != nil {
					t.Fatal(err)
				}
			case !c.rung.IsZero():
				rung = e.ticket(t, org, c.rung)
				if err := e.compiler.WriteTicketLadder(e.ctx, org, e.l, devicecache.LadderWrite{KeyVersion: 1, RungSpacing: 6 * h,
					Slots: map[time.Time][]byte{x: rung}, End: x, MetaExpiry: time.Now().Add(h)}); err != nil {
					t.Fatal(err)
				}
			}
			got, err := e.gateway.TimeTicket(e.ctx, org, v, e.l)
			if err != nil {
				t.Fatal(err)
			}
			if got.Source != c.want || got.Problem != c.problem {
				t.Fatalf("source %q, problem %q; want %q, %q", got.Source, got.Problem, c.want, c.problem)
			}
			want := map[string][]byte{"regular": regular, "rung": rung, "raw": regular, "": nil}[c.served]
			if string(got.Envelope) != string(want) {
				t.Fatalf("served %q, want the %s ticket", got.Envelope, c.served)
			}
		})
	}
}

// TestTimeTicketRungOfAnotherOrganization: a rung stored under one organization's binding but naming another
// organization is never served; the device gets its regular ticket. The seal binds the slot to the organization
// key, so only the ticket's own organization field guards this case.
func TestTimeTicketRungOfAnotherOrganization(t *testing.T) {
	e := newLadderEnv(t)
	v := e.valkeyNow(t)
	x := e.l.Slot(v)
	org := uuid.New()
	regular := e.putRegular(t, org, x.Add(-time.Hour))
	foreign := e.ticket(t, uuid.New(), x)
	if err := e.compiler.WriteTicketLadder(e.ctx, org, e.l, devicecache.LadderWrite{KeyVersion: 1, RungSpacing: 6 * time.Hour,
		Slots: map[time.Time][]byte{x: foreign}, End: x, MetaExpiry: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	got, err := e.gateway.TimeTicket(e.ctx, org, v, e.l)
	if err != nil {
		t.Fatal(err)
	}
	if got.Source != devicecache.TicketIssued || got.Problem != devicecache.LadderInvalid || string(got.Envelope) != string(regular) {
		t.Fatalf("source %q, problem %q, served %q; want the regular ticket with problem %q", got.Source, got.Problem, got.Envelope, devicecache.LadderInvalid)
	}
}

// TestTimeTicketLadderFallbacks (plan M4c.2 decision 7.4): every ladder problem serves the regular ticket and names
// the problem; only a failing GET of the regular ticket is an error.
func TestTimeTicketLadderFallbacks(t *testing.T) {
	e := newLadderEnv(t)
	v := e.valkeyNow(t)
	x := e.l.Slot(v)
	check := func(t *testing.T, c *devicecache.Cache, org uuid.UUID, l devicecache.TicketLadder, regular []byte, problem devicecache.LadderProblem) {
		t.Helper()
		got, err := c.TimeTicket(e.ctx, org, v, l)
		if err != nil {
			t.Fatalf("error %v, want the regular ticket", err)
		}
		if string(got.Envelope) != string(regular) || got.Source != devicecache.TicketIssued || got.Problem != problem {
			t.Fatalf("source %q, problem %q; want the regular ticket and %q", got.Source, got.Problem, problem)
		}
	}
	setup := func(t *testing.T) (uuid.UUID, []byte) {
		org := uuid.New()
		regular := e.putRegular(t, org, x.Add(-time.Hour))
		e.write(t, org, e.l, map[time.Time]time.Time{x.Add(-6 * time.Hour): x.Add(-6 * time.Hour), x: x})
		return org, regular
	}
	t.Run("ladder is a string", func(t *testing.T) {
		org := uuid.New()
		regular := e.putRegular(t, org, x.Add(-time.Hour))
		if err := e.admin.Do(e.ctx, e.admin.B().Set().Key("tt:"+org.String()+":ladder").Value("x").Build()).Error(); err != nil {
			t.Fatal(err)
		}
		check(t, e.gateway, org, e.l, regular, devicecache.LadderRead)
	})
	t.Run("TIME refused", func(t *testing.T) {
		org, regular := setup(t)
		check(t, devicecache.New(e.admin), org, e.l, regular, devicecache.LadderRead)
	})
	t.Run("no keyring", func(t *testing.T) {
		org, regular := setup(t)
		check(t, e.gateway, org, devicecache.LadderFor(false, nil), regular, devicecache.LadderOpen)
	})
	t.Run("another key", func(t *testing.T) {
		org, regular := setup(t)
		check(t, e.gateway, org, devicecache.LadderFor(false, keyring(t, ladderToken(t))), regular, devicecache.LadderOpen)
	})
	t.Run("moved to another organization", func(t *testing.T) {
		a, _ := setup(t)
		b := uuid.New()
		regular := e.putRegular(t, b, x.Add(-time.Hour))
		e.write(t, b, e.l, map[time.Time]time.Time{x.Add(-6 * time.Hour): x.Add(-6 * time.Hour)})
		copyField(t, e, "tt:"+a.String()+":ladder", strconv.FormatInt(x.Unix(), 10), "tt:"+b.String()+":ladder", strconv.FormatInt(x.Unix(), 10))
		check(t, e.gateway, b, e.l, regular, devicecache.LadderOpen)
	})
	t.Run("moved to another slot", func(t *testing.T) {
		org, regular := setup(t)
		key := "tt:" + org.String() + ":ladder"
		copyField(t, e, key, strconv.FormatInt(x.Add(-6*time.Hour).Unix(), 10), key, strconv.FormatInt(x.Unix(), 10))
		check(t, e.gateway, org, e.l, regular, devicecache.LadderOpen)
	})
	t.Run("issued after its slot", func(t *testing.T) {
		org := uuid.New()
		regular := e.putRegular(t, org, x.Add(-time.Hour))
		e.write(t, org, e.l, map[time.Time]time.Time{x: x.Add(6 * time.Hour)})
		check(t, e.gateway, org, e.l, regular, devicecache.LadderInvalid)
	})
	t.Run("issued Horizon/2 before its slot", func(t *testing.T) {
		org := uuid.New()
		regular := e.putRegular(t, org, x.Add(-time.Hour))
		e.write(t, org, e.l, map[time.Time]time.Time{x: x.Add(-e.l.Horizon / 2)})
		check(t, e.gateway, org, e.l, regular, devicecache.LadderInvalid)
	})
	t.Run("regular ticket unreadable", func(t *testing.T) {
		org := uuid.New()
		if err := e.admin.Do(e.ctx, e.admin.B().Hset().Key("tt:"+org.String()).FieldValue().FieldValue("f", "v").Build()).Error(); err != nil {
			t.Fatal(err)
		}
		if _, err := e.gateway.TimeTicket(e.ctx, org, v, e.l); err == nil {
			t.Fatal("a failing GET of the regular ticket is not an error")
		}
	})
}

func copyField(t *testing.T, e *ladderEnv, fromKey, fromField, toKey, toField string) {
	t.Helper()
	val, err := e.admin.Do(e.ctx, e.admin.B().Hget().Key(fromKey).Field(fromField).Build()).ToString()
	if err != nil {
		t.Fatal(err)
	}
	if err := e.admin.Do(e.ctx, e.admin.B().Hset().Key(toKey).FieldValue().FieldValue(toField, val).Build()).Error(); err != nil {
		t.Fatal(err)
	}
}

// TestTimeTicketClockGuard (plan M4c.2 decision 7.3): the due slot follows the earlier of the gateway's and Valkey's
// clock, so a gateway clock that runs ahead never releases a later rung.
func TestTimeTicketClockGuard(t *testing.T) {
	e := newLadderEnv(t)
	org := uuid.New()
	v := e.valkeyNow(t)
	x := e.l.Slot(v)
	regular := e.putRegular(t, org, x.Add(-12*time.Hour))
	rungs := map[time.Time]time.Time{}
	for _, d := range []time.Duration{-6, 0, 6, 12} {
		s := x.Add(d * time.Hour)
		rungs[s] = s
	}
	e.write(t, org, e.l, rungs)
	for _, c := range []struct {
		name string
		now  time.Time
		want time.Time // zero: the regular ticket
	}{
		{"same clock", v, x},
		{"gateway one slot ahead", v.Add(6 * time.Hour), x},
		{"gateway two slots ahead", v.Add(12 * time.Hour), time.Time{}},
		{"gateway behind", v.Add(-6 * time.Hour), x.Add(-6 * time.Hour)},
	} {
		got, err := e.gateway.TimeTicket(e.ctx, org, c.now, e.l)
		if err != nil {
			t.Fatal(err)
		}
		if c.want.IsZero() {
			if string(got.Envelope) != string(regular) || got.Problem != "" {
				t.Errorf("%s: source %q, problem %q; want the regular ticket, no problem", c.name, got.Source, got.Problem)
			}
			continue
		}
		if got.Source != devicecache.TicketRung || !issuedAt(t, got.Envelope).Equal(c.want) {
			t.Errorf("%s: source %q, want the rung of %v", c.name, got.Source, c.want)
		}
	}
}

// TestTimeTicketNeverAhead (plan M4c.2 decision 7.6): over a whole ladder, no served ticket is issued after the
// gateway's time.
func TestTimeTicketNeverAhead(t *testing.T) {
	e := newLadderEnv(t)
	for _, spacing := range []time.Duration{12 * time.Hour, 48 * time.Hour} {
		org := uuid.New()
		hor := e.l.OrgHorizon(spacing)
		start := e.l.Slot(e.valkeyNow(t).Add(-hor))
		wanted := e.l.Wanted(start, hor)
		if want := map[time.Duration]int{12 * time.Hour: 15, 48 * time.Hour: 57}[spacing]; len(wanted) != want {
			t.Fatalf("spacing %v: %d slots, want %d", spacing, len(wanted), want)
		}
		rungs := map[time.Time]time.Time{}
		for _, s := range wanted {
			rungs[s] = devicecache.RungAt(s, spacing)
		}
		e.write(t, org, e.l, rungs)
		for now := start; !now.After(start.Add(hor)); now = now.Add(7*time.Minute + 13*time.Second) {
			got, err := e.gateway.TimeTicket(e.ctx, org, now, e.l)
			if err != nil {
				t.Fatal(err)
			}
			if got.Source != devicecache.TicketRung {
				t.Fatalf("spacing %v, now %v: source %q, problem %q", spacing, now, got.Source, got.Problem)
			}
			if at := issuedAt(t, got.Envelope); at.After(now) {
				t.Fatalf("spacing %v: served %v at %v", spacing, at, now)
			}
		}
	}
}

// TestTicketLadderExpiry (plan M4c.2 decision 19): the ladder expires one grid step after its last slot and the
// metadata at MetaExpiry, so a key orphaned by an organization deletion goes away by itself.
func TestTicketLadderExpiry(t *testing.T) {
	e := newLadderEnv(t)
	org := uuid.New()
	pexpire := func(key string) int64 {
		t.Helper()
		ms, err := e.admin.Do(e.ctx, e.admin.B().Pexpiretime().Key(key).Build()).AsInt64()
		if err != nil {
			t.Fatal(err)
		}
		return ms
	}
	ladder, meta := "tt:"+org.String()+":ladder", "tts:"+org.String()
	x := e.l.Slot(time.Now())
	metaExpiry := time.Now().Add(e.l.Horizon + e.l.Grid).Truncate(time.Millisecond)
	if err := e.compiler.PutTimeTicket(e.ctx, org, e.ticket(t, org, x), x, metaExpiry); err != nil {
		t.Fatal(err)
	}
	if got := pexpire(meta); got != metaExpiry.UnixMilli() {
		t.Fatalf("tts after PutTimeTicket expires at %d, want %d", got, metaExpiry.UnixMilli())
	}
	end := x.Add(12 * time.Hour)
	metaExpiry = metaExpiry.Add(time.Minute)
	write := func(slots map[time.Time][]byte, end time.Time) {
		t.Helper()
		if err := e.compiler.WriteTicketLadder(e.ctx, org, e.l, devicecache.LadderWrite{KeyVersion: 1, RungSpacing: 6 * time.Hour,
			Slots: slots, End: end, MetaExpiry: metaExpiry}); err != nil {
			t.Fatal(err)
		}
	}
	write(map[time.Time][]byte{x: e.ticket(t, org, x), end: e.ticket(t, org, end)}, end)
	if got := pexpire(ladder); got != end.Add(e.l.Grid).UnixMilli() {
		t.Fatalf("ladder expires at %d, want %d", got, end.Add(e.l.Grid).UnixMilli())
	}
	if got := pexpire(meta); got != metaExpiry.UnixMilli() {
		t.Fatalf("tts after WriteTicketLadder expires at %d, want %d", got, metaExpiry.UnixMilli())
	}
	later := end.Add(6 * time.Hour)
	write(map[time.Time][]byte{later: e.ticket(t, org, later)}, later)
	if got := pexpire(ladder); got != later.Add(e.l.Grid).UnixMilli() {
		t.Fatalf("an add that extends the ladder left its expiry at %d", got)
	}

	short := devicecache.TicketLadder{Grid: time.Second, Horizon: 10 * time.Second, Day: time.Second, Keyring: e.l.Keyring}
	other := uuid.New()
	last := short.Slot(time.Now()).Add(2 * time.Second)
	if err := e.compiler.WriteTicketLadder(e.ctx, other, short, devicecache.LadderWrite{KeyVersion: 1, RungSpacing: time.Second,
		Slots: map[time.Time][]byte{last: e.ticket(t, other, last)}, End: last, MetaExpiry: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(4 * time.Second)
	if n, err := e.admin.Do(e.ctx, e.admin.B().Exists().Key("tt:"+other.String()+":ladder").Build()).AsInt64(); err != nil || n != 0 {
		t.Fatalf("the ladder still exists after its expiry (%d, %v)", n, err)
	}
}

// TestTimeTicketMetadata (plan M4c.2 decision 20): tts:<org> and tts:current carry what the stall probe needs,
// without ticket content.
func TestTimeTicketMetadata(t *testing.T) {
	e := newLadderEnv(t)
	org := uuid.New()
	x := e.l.Slot(time.Now())
	if err := e.compiler.PutTimeTicket(e.ctx, org, e.ticket(t, org, x), x, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	end := x.Add(48 * time.Hour)
	if err := e.compiler.WriteTicketLadder(e.ctx, org, e.l, devicecache.LadderWrite{KeyVersion: 3, RungSpacing: 48 * time.Hour,
		Slots: map[time.Time][]byte{x: e.ticket(t, org, x), end: e.ticket(t, org, end)}, End: end, MetaExpiry: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	meta := func() map[string]string {
		t.Helper()
		m, err := e.admin.Do(e.ctx, e.admin.B().Hgetall().Key("tts:"+org.String()).Build()).AsStrMap()
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	m := meta()
	want := map[string]string{"issued_at": strconv.FormatInt(x.Unix(), 10), "ladder_end": strconv.FormatInt(end.Unix(), 10),
		"kv": "3", "kid": e.l.Keyring.KeyID(), "rs": "172800"}
	for f, v := range want {
		if m[f] != v {
			t.Errorf("tts.%s = %q, want %q", f, m[f], v)
		}
	}
	// The probe reads with the worker's user once its selectors exist (PDK-1328b); here the reads use a user with
	// every read command, which proves the result, not the ACL.
	reader := devicecache.New(e.admin)
	st, err := reader.TimeTicketStatus(e.ctx, org)
	if err != nil {
		t.Fatal(err)
	}
	if !st.IssuedAt.Equal(x) || !st.LadderEnd.Equal(end) || st.KeyVersion != 3 || st.KeyID != e.l.Keyring.KeyID() || st.RungSpacing != 48*time.Hour {
		t.Fatalf("status %+v", st)
	}
	if err := e.compiler.PutTimeTicketKeys(e.ctx, 3, e.l.Keyring.KeyID()); err != nil {
		t.Fatal(err)
	}
	if kv, kid, err := reader.TimeTicketKeys(e.ctx); err != nil || kv != 3 || kid != e.l.Keyring.KeyID() {
		t.Fatalf("TimeTicketKeys = %d, %q, %v", kv, kid, err)
	}
	if err := e.compiler.DeleteTicketLadder(e.ctx, org); err != nil {
		t.Fatal(err)
	}
	m = meta()
	if len(m) != 1 || m["issued_at"] != want["issued_at"] {
		t.Fatalf("tts after DeleteTicketLadder = %v, want only issued_at", m)
	}
	if n, _ := e.admin.Do(e.ctx, e.admin.B().Exists().Key("tt:"+org.String()+":ladder").Build()).AsInt64(); n != 0 {
		t.Fatal("the ladder survived DeleteTicketLadder")
	}
	if st, err := reader.TimeTicketStatus(e.ctx, org); err != nil || !st.LadderEnd.IsZero() || st.KeyID != "" {
		t.Fatalf("status after the deletion %+v, %v", st, err)
	}
	if s, err := e.compiler.TicketLadderState(e.ctx, org); err != nil || s.KeyVersion != 0 || len(s.Slots) != 0 {
		t.Fatalf("state after the deletion %+v, %v", s, err)
	}
}

// TestTicketLadderStateAndPrune: the compiler reads its ladder's kv, kid, rs and slots and removes past slots.
func TestTicketLadderStateAndPrune(t *testing.T) {
	e := newLadderEnv(t)
	org := uuid.New()
	x := e.l.Slot(time.Now())
	e.write(t, org, e.l, map[time.Time]time.Time{x.Add(-6 * time.Hour): x.Add(-6 * time.Hour), x: x, x.Add(6 * time.Hour): x})
	st, err := e.compiler.TicketLadderState(e.ctx, org)
	if err != nil || st.KeyVersion != 1 || st.KeyID != e.l.Keyring.KeyID() || st.RungSpacing != 48*time.Hour || len(st.Slots) != 3 ||
		!st.Slots[0].Equal(x.Add(-6*time.Hour)) {
		t.Fatalf("state %+v, %v", st, err)
	}
	if err := e.compiler.PruneTicketLadder(e.ctx, org, st.Slots[:1]); err != nil {
		t.Fatal(err)
	}
	if err := e.compiler.PruneTicketLadder(e.ctx, org, nil); err != nil {
		t.Fatal(err)
	}
	if st, err = e.compiler.TicketLadderState(e.ctx, org); err != nil || len(st.Slots) != 2 || !st.Slots[0].Equal(x) {
		t.Fatalf("state after the prune %+v, %v", st, err)
	}
	if err := e.compiler.WriteTicketLadder(e.ctx, org, devicecache.LadderFor(false, nil), devicecache.LadderWrite{}); !errors.Is(err, devicecache.ErrLadderKeyUnavailable) {
		t.Fatalf("a write without keyring: %v", err)
	}
	if strings.Contains(st.KeyID, "=") {
		t.Fatal("the key id is not hex")
	}
}
