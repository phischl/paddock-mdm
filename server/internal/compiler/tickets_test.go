package compiler_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	vk "github.com/valkey-io/valkey-go"

	"github.com/phischl/paddock-mdm/pkg/dsse"
	"github.com/phischl/paddock-mdm/pkg/timeticket"
	"github.com/phischl/paddock-mdm/server/internal/compiler"
	"github.com/phischl/paddock-mdm/server/internal/devicecache"
	"github.com/phischl/paddock-mdm/server/internal/domain/statechange"
	"github.com/phischl/paddock-mdm/server/internal/platform/bao"
	"github.com/phischl/paddock-mdm/server/internal/platform/db"
	"github.com/phischl/paddock-mdm/server/internal/testsupport/pgtest"
	"github.com/phischl/paddock-mdm/server/internal/testsupport/valkeytest"
)

// signedRung is one message a fake signer signed, parsed back from its PAE.
type signedRung struct {
	org      string
	issuedAt time.Time
}

// ticketSigner is a Transit fake for the time-ticket key: one ed25519 key per version, signing with version.
type ticketSigner struct {
	mu      sync.Mutex
	keys    map[int]ed25519.PrivateKey
	version int
	fail    bool
	// onSign runs inside SignBatch before it returns, while the round has not written yet.
	onSign func()
	calls  [][]signedRung
}

func newTicketSigner(t *testing.T) *ticketSigner {
	t.Helper()
	s := &ticketSigner{keys: map[int]ed25519.PrivateKey{}, version: 1}
	s.addVersion(t, 1)
	return s
}

func (s *ticketSigner) addVersion(t *testing.T, v int) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	s.keys[v] = priv
	s.mu.Unlock()
}

func (s *ticketSigner) SignBatch(_ context.Context, _ string, msgs [][]byte) ([]bao.RawSignature, error) {
	s.mu.Lock()
	fail, v, on := s.fail, s.version, s.onSign
	priv := s.keys[v]
	s.mu.Unlock()
	if fail {
		return nil, errors.New("transit: sealed")
	}
	if on != nil {
		on()
	}
	out := make([]bao.RawSignature, len(msgs))
	var call []signedRung
	for i, m := range msgs {
		out[i] = bao.RawSignature{Value: ed25519.Sign(priv, m), KeyVersion: v}
		// PAE = "DSSEv1 <len> <type> <len> <payload>"; the canonical payload has no spaces.
		parts := strings.SplitN(string(m), " ", 5)
		var tk timeticket.Ticket
		if err := json.Unmarshal([]byte(parts[4]), &tk); err == nil {
			call = append(call, signedRung{org: tk.OrganizationID, issuedAt: tk.IssuedAt})
		}
	}
	s.mu.Lock()
	s.calls = append(s.calls, call)
	s.mu.Unlock()
	return out, nil
}

// takeCalls returns the rungs of every SignBatch since the last take and resets the record.
func (s *ticketSigner) takeCalls() [][]signedRung {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.calls
	s.calls = nil
	return c
}

func (s *ticketSigner) publicKeys() map[string]ed25519.PublicKey {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]ed25519.PublicKey{}
	for v, k := range s.keys {
		out["time-ticket:v"+strconv.Itoa(v)] = k.Public().(ed25519.PublicKey)
	}
	return out
}

// ticketKeys is the KeyReader fake: versions 1 … newest of the signer's keys, or an error.
type ticketKeys struct {
	s      *ticketSigner
	newest atomic.Int64
	fail   atomic.Bool
}

func (k *ticketKeys) PublicKeys(_ context.Context, _ string) (map[int][]byte, error) {
	if k.fail.Load() {
		return nil, errors.New("openbao: sealed")
	}
	k.s.mu.Lock()
	defer k.s.mu.Unlock()
	out := map[int][]byte{}
	for v := 1; v <= int(k.newest.Load()); v++ {
		out[v] = k.s.keys[v].Public().(ed25519.PublicKey)
	}
	return out, nil
}

func (k *ticketKeys) LatestPublicKeyPEM(context.Context, string) (int, string, error) {
	return 0, "", errors.New("openbao: sealed")
}

// ladderWorld is a compiler with a fake Transit, a real keyring, the compiler's Valkey user and a fake clock.
type ladderWorld struct {
	t        *testing.T
	ctx      context.Context
	super    *pgx.Conn
	pool     *db.OrgPool
	srv      *valkeytest.ACLServer
	admin    vk.Client
	cache    *devicecache.Cache // compiler user
	gateway  *devicecache.Cache // gateway user
	signer   *ticketSigner
	keys     *ticketKeys
	keyring  *devicecache.LadderKeyring
	l        devicecache.TicketLadder
	comp     *compiler.Compiler
	now      time.Time
	nowMu    sync.Mutex
	freshDB  bool
	keyToken string
}

func ladderKeyToken(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// newLadderWorld uses the package's shared database with every other organization's switch turned off, or a fresh
// database for tests that create many organizations.
func newLadderWorld(t *testing.T, development, freshDB bool) *ladderWorld {
	t.Helper()
	ctx := context.Background()
	var env pgtest.Paddock
	if freshDB {
		env = pgtest.StartPaddock(t)
	} else {
		env = pgtest.SharedPaddock(t)
	}
	pool, err := db.NewOrgPool(ctx, env.Compiler, db.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	super, err := pgx.Connect(ctx, env.Super)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = super.Close(ctx) })
	srv := valkeytest.StartACL(t)
	w := &ladderWorld{t: t, ctx: ctx, super: super, pool: pool, srv: srv, admin: srv.Client(t, "acceptance"),
		cache: devicecache.New(srv.Client(t, "compiler")), gateway: devicecache.New(srv.Client(t, "gateway")),
		signer: newTicketSigner(t), freshDB: freshDB, keyToken: ladderKeyToken(t), now: time.Now().UTC()}
	w.keys = &ticketKeys{s: w.signer}
	w.keys.newest.Store(1)
	w.keyring = mustLadderKeyring(t, w.keyToken)
	w.l = devicecache.LadderFor(development, w.keyring)
	w.comp = w.newCompiler(w.l)
	w.exec("UPDATE organization_dms_settings SET enabled = false")
	return w
}

func mustLadderKeyring(t *testing.T, content string) *devicecache.LadderKeyring {
	t.Helper()
	k, err := devicecache.ParseLadderKeyring(content)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func (w *ladderWorld) newCompiler(l devicecache.TicketLadder) *compiler.Compiler {
	c := compiler.New(w.pool, w.signer, nil, w.cache, compiler.Config{Keys: w.keys, TicketLadder: l})
	c.SetNow(w.clock)
	return c
}

func (w *ladderWorld) clock() time.Time {
	w.nowMu.Lock()
	defer w.nowMu.Unlock()
	return w.now
}

func (w *ladderWorld) setNow(t time.Time) {
	w.nowMu.Lock()
	w.now = t.UTC()
	w.nowMu.Unlock()
}

func (w *ladderWorld) exec(sql string, args ...any) {
	w.t.Helper()
	if _, err := w.super.Exec(w.ctx, sql, args...); err != nil {
		w.t.Fatalf("%s: %v", sql, err)
	}
}

func warnArray(warn []int) string {
	s := make([]string, len(warn))
	for i, d := range warn {
		s[i] = strconv.Itoa(d)
	}
	return "{" + strings.Join(s, ",") + "}"
}

// org creates an organization with its switch settings.
func (w *ladderWorld) org(enabled bool, period int, warn []int) uuid.UUID {
	w.t.Helper()
	id := uuid.Must(uuid.NewV7())
	w.exec("INSERT INTO organization (id, slug, name, status) VALUES ($1, $2, 'L', 'active')", id, "l"+strings.ReplaceAll(id.String(), "-", "")[20:])
	w.exec("INSERT INTO organization_dms_settings (organization_id, enabled, period_days, warn_days) VALUES ($1, $2, $3, $4)",
		id, enabled, period, warnArray(warn))
	return id
}

func (w *ladderWorld) setDMS(org uuid.UUID, enabled bool, period int, warn []int) {
	w.t.Helper()
	w.exec("UPDATE organization_dms_settings SET enabled = $2, period_days = $3, warn_days = $4 WHERE organization_id = $1",
		org, enabled, period, warnArray(warn))
}

func (w *ladderWorld) topUp() error { return w.comp.TopUpTicketLadders(w.ctx) }

func (w *ladderWorld) mustTopUp() {
	w.t.Helper()
	if err := w.topUp(); err != nil {
		w.t.Fatal(err)
	}
}

func ladderKey(org uuid.UUID) string { return "tt:" + org.String() + ":ladder" }

// ladder reads the organization's ladder: its numeric slots opened with the world's keyring, and kv, kid and rs.
func (w *ladderWorld) ladder(org uuid.UUID) (slots map[time.Time][]byte, meta map[string]string) {
	w.t.Helper()
	return w.ladderWith(org, w.keyring)
}

func (w *ladderWorld) ladderWith(org uuid.UUID, k *devicecache.LadderKeyring) (map[time.Time][]byte, map[string]string) {
	w.t.Helper()
	m, err := w.admin.Do(w.ctx, w.admin.B().Hgetall().Key(ladderKey(org)).Build()).AsStrMap()
	if err != nil {
		w.t.Fatal(err)
	}
	slots, meta := map[time.Time][]byte{}, map[string]string{}
	for f, v := range m {
		u, err := strconv.ParseInt(f, 10, 64)
		if err != nil {
			meta[f] = v
			continue
		}
		slot := time.Unix(u, 0).UTC()
		env, err := k.Open(org, slot, []byte(v))
		if err != nil {
			w.t.Fatalf("slot %v of %s does not open: %v", slot, org, err)
		}
		slots[slot] = env
	}
	return slots, meta
}

func (w *ladderWorld) exists(key string) bool {
	w.t.Helper()
	n, err := w.admin.Do(w.ctx, w.admin.B().Exists().Key(key).Build()).AsInt64()
	if err != nil {
		w.t.Fatal(err)
	}
	return n == 1
}

func (w *ladderWorld) metaField(org uuid.UUID, field string) string {
	w.t.Helper()
	v, err := w.admin.Do(w.ctx, w.admin.B().Hget().Key("tts:"+org.String()).Field(field).Build()).ToString()
	if err != nil && !vk.IsValkeyNil(err) {
		w.t.Fatal(err)
	}
	return v
}

// verify checks an envelope with the agent's verifier and returns its issued_at.
func (w *ladderWorld) verify(org uuid.UUID, env []byte) time.Time {
	w.t.Helper()
	tk, err := timeticket.Verify(env, w.signer.publicKeys(), org.String())
	if err != nil {
		w.t.Fatalf("ticket does not verify: %v", err)
	}
	return tk.IssuedAt
}

func keyIDOf(t *testing.T, env []byte) string {
	t.Helper()
	e, _, err := dsse.Decode(env)
	if err != nil || len(e.Signatures) != 1 {
		t.Fatalf("envelope: %v", err)
	}
	return e.Signatures[0].KeyID
}

// wantComplete asserts a complete ladder of org at time now with spacing: every wanted slot, each the due rung.
func (w *ladderWorld) wantComplete(org uuid.UUID, now time.Time, spacing time.Duration, kv int) map[time.Time][]byte {
	w.t.Helper()
	slots, meta := w.ladder(org)
	wanted := w.l.Wanted(now, w.l.OrgHorizon(spacing))
	if len(slots) != len(wanted) {
		w.t.Fatalf("%s: %d slots, want %d", org, len(slots), len(wanted))
	}
	for _, s := range wanted {
		env, ok := slots[s]
		if !ok {
			w.t.Fatalf("%s: slot %v missing", org, s)
		}
		if at := w.verify(org, env); !at.Equal(devicecache.RungAt(s, spacing)) {
			w.t.Fatalf("%s: slot %v holds the rung of %v, want %v", org, s, at, devicecache.RungAt(s, spacing))
		}
	}
	if meta["kv"] != strconv.Itoa(kv) || meta["kid"] != w.keyring.KeyID() || meta["rs"] != strconv.FormatInt(int64(spacing/time.Second), 10) {
		w.t.Fatalf("%s: kv %q kid %q rs %q", org, meta["kv"], meta["kid"], meta["rs"])
	}
	return slots
}

func distinctFor(calls [][]signedRung, org uuid.UUID) []time.Time {
	seen := map[int64]bool{}
	var out []time.Time
	for _, c := range calls {
		for _, r := range c {
			if r.org == org.String() && !seen[r.issuedAt.Unix()] {
				seen[r.issuedAt.Unix()] = true
				out = append(out, r.issuedAt)
			}
		}
	}
	slices.SortFunc(out, func(a, b time.Time) int { return a.Compare(b) })
	return out
}

const (
	day  = 24 * time.Hour
	grid = 6 * time.Hour
)

// TestTopUpFillsArmedOnly (plan M4c.2 decisions 4, 6 and 23): an organization with the switch on gets the slots of its
// organization horizon and only the distinct rungs of its spacing; every other organization gets none.
func TestTopUpFillsArmedOnly(t *testing.T) {
	w := newLadderWorld(t, false, false)
	a, b, off := w.org(true, 7, []int{3}), w.org(true, 7, []int{6}), w.org(false, 30, []int{3, 1})
	w.mustTopUp()
	calls := w.signer.takeCalls()
	if len(calls) != 1 {
		t.Fatalf("%d SignBatch calls, want one", len(calls))
	}
	slotsA := w.wantComplete(a, w.now, 2*day, 1)
	if len(slotsA) != 57 {
		t.Fatalf("a: %d slots", len(slotsA))
	}
	rungsA := distinctFor(calls, a)
	if len(rungsA) != 8 {
		t.Fatalf("a: %d distinct rungs signed, want 8", len(rungsA))
	}
	for _, r := range rungsA {
		if r.Unix()%int64(2*day/time.Second) != 0 {
			t.Fatalf("a: rung %v is not a multiple of 2 days", r)
		}
	}
	slotsB := w.wantComplete(b, w.now, 12*time.Hour, 1)
	rungsB := distinctFor(calls, b)
	var last time.Time
	for s := range slotsB {
		if s.After(last) {
			last = s
		}
	}
	if len(slotsB) != 15 || len(rungsB) != 8 || !last.Equal(w.l.Slot(w.now).Add(84*time.Hour)) {
		t.Fatalf("b: %d slots, %d rungs, last %v", len(slotsB), len(rungsB), last)
	}
	for _, r := range rungsB {
		if r.Unix()%43200 != 0 {
			t.Fatalf("b: rung %v is not a multiple of 12 hours", r)
		}
	}
	if w.exists(ladderKey(off)) || len(distinctFor(calls, off)) != 0 {
		t.Fatal("an organization with the switch off got a ladder")
	}

	w.setDMS(a, false, 7, []int{3})
	w.mustTopUp()
	if w.exists(ladderKey(a)) {
		t.Fatal("the round did not delete the ladder of a switch turned off")
	}

	d := newLadderWorld(t, true, false)
	none := d.org(true, 7, []int{6})
	prior := d.org(true, 7, []int{6})
	if err := d.cache.WriteTicketLadder(d.ctx, prior, d.l, devicecache.LadderWrite{KeyVersion: 1, RungSpacing: time.Minute,
		Slots: map[time.Time][]byte{d.l.Slot(d.now): []byte("x")}, End: d.l.Slot(d.now), MetaExpiry: d.now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	d.mustTopUp()
	if d.exists(ladderKey(none)) || d.exists(ladderKey(prior)) {
		t.Fatal("development settings without room for a rung kept or got a ladder")
	}
}

// TestTopUpIncremental (plan M4c.2 decision 6): one grid step later exactly one slot is added and signed, and the past
// slot is pruned.
func TestTopUpIncremental(t *testing.T) {
	w := newLadderWorld(t, false, false)
	org := w.org(true, 7, []int{3})
	w.mustTopUp()
	w.signer.takeCalls()
	before, _ := w.ladder(org)
	w.setNow(w.now.Add(grid))
	w.mustTopUp()
	calls := w.signer.takeCalls()
	if n := len(calls); n != 1 || len(calls[0]) != 1 {
		t.Fatalf("calls %v, want one rung signed", calls)
	}
	after := w.wantComplete(org, w.now, 2*day, 1)
	added, removed := 0, 0
	for s := range after {
		if _, ok := before[s]; !ok {
			added++
		}
	}
	for s := range before {
		if _, ok := after[s]; !ok {
			removed++
			if !s.Before(w.l.Slot(w.now)) {
				t.Fatalf("slot %v removed although it is not past", s)
			}
		}
	}
	if added != 1 || removed != 1 {
		t.Fatalf("added %d, removed %d", added, removed)
	}
}

// TestTopUpSpacingChange (plan M4c.2 decision 6 steps 3 and 4): new settings rebuild the ladder with the new spacing,
// and spacing rebuilds go before key rebuilds.
func TestTopUpSpacingChange(t *testing.T) {
	w := newLadderWorld(t, false, false)
	org := w.org(true, 7, []int{3})
	w.mustTopUp()
	w.setDMS(org, true, 30, []int{3, 1})
	w.signer.takeCalls()
	w.mustTopUp()
	w.wantComplete(org, w.now, 7*day, 1)
	if n := len(distinctFor(w.signer.takeCalls(), org)); n != 3 {
		t.Fatalf("%d distinct rungs for spacing 7 days, want 3", n)
	}
	w.setDMS(org, false, 30, []int{3, 1})

	ids := []uuid.UUID{w.org(true, 7, []int{3}), w.org(true, 7, []int{3})}
	sort.Slice(ids, func(i, j int) bool { return ids[i].String() < ids[j].String() })
	keyOnly, spacing := ids[0], ids[1]
	w.mustTopUp()
	w.signer.addVersion(t, 2)
	w.signer.version = 2
	w.keys.newest.Store(2)
	w.setDMS(spacing, true, 7, []int{6})
	w.comp.SetLadderBudget(8)
	w.mustTopUp()
	if _, meta := w.ladder(spacing); meta["rs"] != "43200" || meta["kv"] != "2" {
		t.Fatalf("the spacing change was not rebuilt first: %v", meta)
	}
	if _, meta := w.ladder(keyOnly); meta["kv"] != "1" {
		t.Fatalf("the key rebuild went before the spacing rebuild: %v", meta)
	}
	w.comp.SetLadderBudget(devicecache.MaxRungsPerRound)
	w.mustTopUp()
	w.wantComplete(keyOnly, w.now, 2*day, 2)
}

// TestTopUpKeyRotation (plan M4c.2 decisions 6 and 21): a newer Transit version replaces the ladder; a signature of
// another version stores nothing.
func TestTopUpKeyRotation(t *testing.T) {
	w := newLadderWorld(t, false, false)
	org := w.org(true, 7, []int{3})
	w.mustTopUp()
	w.signer.addVersion(t, 2)
	w.keys.newest.Store(2)
	if err := w.topUp(); err == nil {
		t.Fatal("a signature of version 1 for newest version 2 was accepted")
	}
	w.wantComplete(org, w.now, 2*day, 1)
	w.signer.version = 2
	w.mustTopUp()
	for _, env := range w.wantComplete(org, w.now, 2*day, 2) {
		if id := keyIDOf(t, env); id != "time-ticket:v2" {
			t.Fatalf("rung signed by %s after the rotation", id)
		}
	}
}

// TestTopUpRotationNoGap (plan M4c.2 decision 21): neither a Transit rotation, nor a ladder-key rotation, nor a
// rebuild cut by the budget leaves an organization with the switch on without a ladder the gateway can serve.
func TestTopUpRotationNoGap(t *testing.T) {
	t.Run("Transit rotation", func(t *testing.T) {
		w := newLadderWorld(t, false, false)
		org := w.org(true, 7, []int{3})
		w.mustTopUp()
		w.signer.addVersion(t, 2)
		w.signer.version = 2
		w.keys.newest.Store(2)
		var minLen atomic.Int64
		minLen.Store(1 << 30)
		stop := make(chan struct{})
		done := make(chan struct{})
		go func() {
			defer close(done)
			for {
				select {
				case <-stop:
					return
				default:
				}
				n, err := w.admin.Do(w.ctx, w.admin.B().Hlen().Key(ladderKey(org)).Build()).AsInt64()
				if err == nil && n < minLen.Load() {
					minLen.Store(n)
				}
			}
		}()
		var inside bool
		w.signer.onSign = func() {
			inside = true
			if _, meta := w.ladder(org); meta["kv"] != "1" {
				t.Errorf("the v1 ladder was replaced before the signature: %v", meta)
			}
			if got, err := w.gateway.TimeTicket(w.ctx, org, time.Now(), w.l); err != nil || got.Source != devicecache.TicketRung {
				t.Errorf("no rung served during the rotation: %+v, %v", got, err)
			}
		}
		w.mustTopUp()
		close(stop)
		<-done
		if !inside {
			t.Fatal("the round did not sign")
		}
		w.wantComplete(org, w.now, 2*day, 2)
		if minLen.Load() < 60 {
			t.Fatalf("the ladder had %d fields during the round, want at least 60", minLen.Load())
		}
	})
	t.Run("ladder-key rotation", func(t *testing.T) {
		w := newLadderWorld(t, false, false)
		org := w.org(true, 7, []int{3})
		w.mustTopUp()
		k2 := ladderKeyToken(t)
		both := mustLadderKeyring(t, k2+"\n"+w.keyToken)
		gw := devicecache.LadderFor(false, both)
		serve := func(when string) {
			if got, err := w.gateway.TimeTicket(w.ctx, org, time.Now(), gw); err != nil || got.Source != devicecache.TicketRung {
				t.Errorf("%s: no rung served under [k2, k1]: %+v, %v", when, got, err)
			}
		}
		serve("before")
		w.signer.onSign = func() { serve("during") }
		w.keyring = both
		w.l = gw
		w.comp = w.newCompiler(gw)
		w.mustTopUp()
		serve("after")
		w.wantComplete(org, w.now, 2*day, 1)
		if _, meta := w.ladder(org); meta["kid"] != mustLadderKeyring(t, k2).KeyID() {
			t.Fatalf("rebuilt under %s, want kid(k2)", meta["kid"])
		}
	})
	t.Run("rebuild over the budget", func(t *testing.T) {
		w := newLadderWorld(t, false, true)
		orgs := w.manyOrgs(1300, 7, []int{6})
		// 10 400 rungs take two rounds to fill at version 1.
		w.mustTopUp()
		w.mustTopUp()
		w.wantAllLaddered(orgs, 18)
		w.signer.addVersion(t, 2)
		w.signer.version = 2
		w.keys.newest.Store(2)
		w.signer.onSign = func() { w.wantAllLaddered(orgs, 18) }
		w.mustTopUp()
		w.wantAllLaddered(orgs, 18)
		if v2 := w.countKV(orgs, "2"); v2 != 1250 {
			t.Fatalf("round 1 rebuilt %d organizations, want 1250", v2)
		}
		w.mustTopUp()
		if v2 := w.countKV(orgs, "2"); v2 != 1300 {
			t.Fatalf("round 2 left %d organizations on version 1", 1300-v2)
		}
	})
}

// manyOrgs creates n organizations with the same settings in one statement.
func (w *ladderWorld) manyOrgs(n, period int, warn []int) []uuid.UUID {
	w.t.Helper()
	rows, err := w.super.Query(w.ctx, `INSERT INTO organization (id, slug, name, status)
		SELECT gen_random_uuid(), 'many-' || lpad(i::text, 5, '0'), 'M', 'active' FROM generate_series(1, $1) i RETURNING id`, n)
	if err != nil {
		w.t.Fatal(err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		w.t.Fatal(err)
	}
	w.exec("INSERT INTO organization_dms_settings (organization_id, enabled, period_days, warn_days) SELECT unnest($1::uuid[]), true, $2, $3",
		ids, period, warnArray(warn))
	return ids
}

func (w *ladderWorld) wantAllLaddered(orgs []uuid.UUID, fields int64) {
	w.t.Helper()
	cmds := make(vk.Commands, len(orgs))
	for i, o := range orgs {
		cmds[i] = w.admin.B().Hlen().Key(ladderKey(o)).Build()
	}
	for i, r := range w.admin.DoMulti(w.ctx, cmds...) {
		if n, err := r.AsInt64(); err != nil || n != fields {
			w.t.Fatalf("organization %s has %d ladder fields (%v), want %d", orgs[i], n, err, fields)
		}
	}
}

func (w *ladderWorld) countKV(orgs []uuid.UUID, kv string) int {
	w.t.Helper()
	cmds := make(vk.Commands, len(orgs))
	for i, o := range orgs {
		cmds[i] = w.admin.B().Hget().Key(ladderKey(o)).Field("kv").Build()
	}
	n := 0
	for _, r := range w.admin.DoMulti(w.ctx, cmds...) {
		if v, _ := r.ToString(); v == kv {
			n++
		}
	}
	return n
}

// TestTopUpCap (plan M4c.2 decision 6 step 4): one round signs at most MaxRungsPerRound distinct rungs, nearest first.
func TestTopUpCap(t *testing.T) {
	w := newLadderWorld(t, false, true)
	orgs := w.manyOrgs(1300, 7, []int{6})
	w.mustTopUp()
	calls := w.signer.takeCalls()
	if len(calls) != 1 || len(calls[0]) != devicecache.MaxRungsPerRound {
		t.Fatalf("signed %d batches, first %d rungs; want one of %d", len(calls), len(calls[0]), devicecache.MaxRungsPerRound)
	}
	signed := map[string]bool{}
	var latest time.Time
	for _, r := range calls[0] {
		signed[r.org+r.issuedAt.String()] = true
		if r.issuedAt.After(latest) {
			latest = r.issuedAt
		}
	}
	unsigned := 0
	for _, o := range orgs {
		for _, s := range w.l.Wanted(w.now, w.l.OrgHorizon(12*time.Hour)) {
			r := devicecache.RungAt(s, 12*time.Hour)
			if signed[o.String()+r.String()] {
				continue
			}
			signed[o.String()+r.String()] = true
			unsigned++
			if r.Before(latest) {
				t.Fatalf("rung %v of %s left unsigned while %v was signed", r, o, latest)
			}
		}
	}
	if unsigned != 400 {
		t.Fatalf("%d rungs left for the next round, want 400", unsigned)
	}
}

// TestTopUpIndependent (plan M4c.2 decision 5): a failure of the regular batch does not stop the ladder, and a failure
// of the ladder does not stop the regular ticket.
func TestTopUpIndependent(t *testing.T) {
	w := newLadderWorld(t, false, false)
	org := w.org(true, 7, []int{3})
	w.mustTopUp()
	w.setNow(w.now.Add(grid))
	w.signer.fail = true
	if err := w.comp.IssueTimeTickets(w.ctx); err == nil {
		t.Fatal("the regular batch did not fail")
	}
	w.signer.fail = false
	w.mustTopUp()
	w.wantComplete(org, w.now, 2*day, 1)

	w.setNow(w.now.Add(grid))
	if err := w.comp.IssueTimeTickets(w.ctx); err != nil {
		t.Fatal(err)
	}
	w.signer.fail = true
	if err := w.topUp(); err == nil {
		t.Fatal("the ladder batch did not fail")
	}
	if at := w.metaField(org, "issued_at"); at != strconv.FormatInt(w.now.Truncate(time.Second).Unix(), 10) {
		t.Fatalf("regular ticket issued_at %q", at)
	}
	slots, _ := w.ladder(org)
	for s := range slots {
		if s.Before(w.l.Slot(w.now)) {
			t.Fatalf("past slot %v not pruned while signing failed", s)
		}
	}
}

// TestTopUpWithoutKeyring (plan M4c.2 decision 15): without a ladder key regular tickets still flow, no ladder is
// written, and a ladder of an organization with the switch off is still deleted.
func TestTopUpWithoutKeyring(t *testing.T) {
	w := newLadderWorld(t, false, false)
	armed, off := w.org(true, 7, []int{3}), w.org(true, 7, []int{3})
	w.mustTopUp()
	w.setDMS(off, false, 7, []int{3})
	if err := w.cache.DeleteTicketLadder(w.ctx, armed); err != nil {
		t.Fatal(err)
	}
	w.comp = w.newCompiler(devicecache.LadderFor(false, nil))
	if err := w.comp.IssueTimeTickets(w.ctx); err != nil {
		t.Fatal(err)
	}
	if err := w.topUp(); !errors.Is(err, devicecache.ErrLadderKeyUnavailable) {
		t.Fatalf("top-up without keyring: %v", err)
	}
	if w.exists(ladderKey(armed)) || w.exists(ladderKey(off)) {
		t.Fatal("a ladder exists without a keyring")
	}
	if w.metaField(armed, "issued_at") == "" {
		t.Fatal("no regular ticket without a keyring")
	}
}

// TestTopUpWhileSealed (plan M4c.2 decision 6 step 1): with OpenBao sealed the round still deletes and prunes, and
// signs and writes nothing.
func TestTopUpWhileSealed(t *testing.T) {
	w := newLadderWorld(t, false, false)
	armed, off := w.org(true, 7, []int{3}), w.org(true, 7, []int{3})
	w.mustTopUp()
	if err := w.cache.PutTimeTicketKeys(w.ctx, 7, "before"); err != nil {
		t.Fatal(err)
	}
	w.setDMS(off, false, 7, []int{3})
	w.setNow(w.now.Add(grid))
	w.keys.fail.Store(true)
	w.signer.fail = true
	w.signer.takeCalls()
	err := w.topUp()
	if err == nil || !strings.Contains(err.Error(), "openbao: sealed") {
		t.Fatalf("top-up while sealed: %v", err)
	}
	if w.exists(ladderKey(off)) {
		t.Fatal("the ladder of a switch turned off survived a sealed OpenBao")
	}
	slots, meta := w.ladder(armed)
	if len(slots) != 56 || meta["kv"] != "1" {
		t.Fatalf("armed: %d slots, kv %q; want the 57 less one pruned", len(slots), meta["kv"])
	}
	if len(w.signer.takeCalls()) != 0 {
		t.Fatal("something was signed while sealed")
	}
	if m, _ := w.admin.Do(w.ctx, w.admin.B().Hgetall().Key("tts:current").Build()).AsStrMap(); m["kid"] != "before" {
		t.Fatalf("tts:current changed: %v", m)
	}
}

// TestSwitchOffDeletesLadderAtOnce (plan M4c.2 decision 18): an organization-wide state change deletes the ladder of
// a switch turned off before any Transit call, so also while OpenBao is sealed.
func TestSwitchOffDeletesLadderAtOnce(t *testing.T) {
	w := newLadderWorld(t, false, false)
	org := w.org(true, 7, []int{3})
	w.mustTopUp()
	w.keys.fail.Store(true)
	w.signer.fail = true
	compile := func(scope string) error {
		return w.comp.Compile(w.ctx, []statechange.Event{{OrganizationID: org, Scope: scope, ID: org}})
	}
	if err := compile(statechange.ScopeOrg); err == nil {
		t.Fatal("a compile with a sealed OpenBao succeeded")
	}
	if !w.exists(ladderKey(org)) {
		t.Fatal("a compile with the switch on deleted the ladder")
	}
	w.setDMS(org, false, 7, []int{3})
	if err := compile(statechange.ScopeDevice); err == nil {
		t.Fatal("a compile with a sealed OpenBao succeeded")
	}
	if !w.exists(ladderKey(org)) {
		t.Fatal("a device-scope compile read the switch")
	}
	if err := compile(statechange.ScopeOrg); err == nil {
		t.Fatal("a compile with a sealed OpenBao succeeded")
	}
	if w.exists(ladderKey(org)) || w.metaField(org, "ladder_end") != "" {
		t.Fatal("the ladder survived the switch-off compile")
	}
}

// TestTopUpRechecksSwitch (plan M4c.2 decision 6 step 6): a switch turned off while the round runs, and a re-read
// that fails, leave no ladder behind.
func TestTopUpRechecksSwitch(t *testing.T) {
	t.Run("switch off", func(t *testing.T) {
		w := newLadderWorld(t, false, false)
		org := w.org(true, 7, []int{3})
		w.signer.onSign = func() { w.setDMS(org, false, 7, []int{3}) }
		w.mustTopUp()
		if w.exists(ladderKey(org)) || w.metaField(org, "ladder_end") != "" {
			t.Fatal("a ladder survived a switch turned off during the round")
		}
	})
	t.Run("settings without a ladder", func(t *testing.T) {
		w := newLadderWorld(t, true, false)
		org := w.org(true, 7, []int{3})
		w.signer.onSign = func() { w.setDMS(org, true, 7, []int{6}) }
		w.mustTopUp()
		if w.exists(ladderKey(org)) || w.metaField(org, "ladder_end") != "" {
			t.Fatal("a ladder survived settings without room for a rung")
		}
	})
	t.Run("failing re-read", func(t *testing.T) {
		w := newLadderWorld(t, false, false)
		a, b := w.org(true, 7, []int{3}), w.org(true, 7, []int{3})
		reread := errors.New("re-read refused")
		w.comp.SetLadderRecheck(func(_ context.Context, org uuid.UUID) (bool, error) {
			if org == a {
				return false, reread
			}
			return true, nil
		})
		err := w.topUp()
		if !errors.Is(err, reread) {
			t.Fatalf("top-up: %v, want the re-read error", err)
		}
		if w.exists(ladderKey(a)) || w.metaField(a, "ladder_end") != "" {
			t.Fatal("the ladder survived a failing re-read")
		}
		w.wantComplete(b, w.now, 2*day, 1)
	})
}

// agentDMS is the agent's acceptance rule (agent/internal/agent/dms.go): a verified ticket newer than the held one
// resets the uptime count.
type agentDMS struct {
	held  time.Time
	reset time.Time
}

func (d *agentDMS) offer(w *ladderWorld, org uuid.UUID, env []byte, at time.Time) bool {
	if env == nil {
		return false
	}
	issued := w.verify(org, env)
	if !issued.After(d.held) {
		return false
	}
	d.held, d.reset = issued, at
	return true
}

// TestLadderKeepsDeviceInContactThroughStall (plan M4c.2 §8 R1): with period 7 and warning 3 a device that keeps
// checking in during a 10-day stall never goes more than one spacing plus one check-in without a newer ticket.
func TestLadderKeepsDeviceInContactThroughStall(t *testing.T) {
	w := newLadderWorld(t, false, false)
	org := w.org(true, 7, []int{3})
	// The gateway's clock guard takes the earlier of its and Valkey's clock: the simulation runs in the past.
	t0 := time.Now().Add(-10*day - 2*time.Hour).UTC().Truncate(time.Minute)
	dev := &agentDMS{reset: t0}
	var maxGap time.Duration
	for at := t0; !at.After(t0.Add(10 * day)); at = at.Add(5 * time.Minute) {
		w.setNow(at)
		since := at.Sub(t0)
		if since == time.Hour {
			w.signer.fail = true
		}
		if since%(10*time.Minute) == 0 && (since <= time.Hour || since%grid == 0) {
			_ = w.comp.IssueTimeTickets(w.ctx)
			_ = w.topUp()
		}
		maxGap = max(maxGap, at.Sub(dev.reset))
		got, err := w.gateway.TimeTicket(w.ctx, org, at, w.l)
		if err != nil {
			t.Fatal(err)
		}
		if got.Envelope != nil && w.verify(org, got.Envelope).After(at) {
			t.Fatalf("served a ticket issued after %v", at)
		}
		dev.offer(w, org, got.Envelope, at)
	}
	if maxGap > 2*day+5*time.Minute {
		t.Fatalf("a device in contact went %v without a newer ticket, more than 2 d 5 min", maxGap)
	}
}

// TestLadderOfflineDeviceStillLocks (plan M4c.2 §8 R2): a device that stops checking in holds no ticket newer than its
// last check-in, so it locks after the period; the stored rungs end at the organization horizon.
func TestLadderOfflineDeviceStillLocks(t *testing.T) {
	w := newLadderWorld(t, false, false)
	org := w.org(true, 7, []int{3})
	t0 := time.Now().Add(-10*day - 2*time.Hour).UTC().Truncate(time.Minute)
	dev := &agentDMS{reset: t0}
	for at := t0; !at.After(t0.Add(2 * day)); at = at.Add(5 * time.Minute) {
		w.setNow(at)
		since := at.Sub(t0)
		if since == time.Hour {
			w.signer.fail = true
		}
		if since%(10*time.Minute) == 0 && since <= time.Hour {
			_ = w.comp.IssueTimeTickets(w.ctx)
			_ = w.topUp()
		}
		got, err := w.gateway.TimeTicket(w.ctx, org, at, w.l)
		if err != nil {
			t.Fatal(err)
		}
		dev.offer(w, org, got.Envelope, at)
	}
	if dev.held.After(t0.Add(2 * day)) {
		t.Fatalf("the device holds a ticket of %v, after its last check-in", dev.held)
	}
	if lock := dev.reset.Add(7 * day); lock.After(t0.Add(9 * day)) {
		t.Fatalf("the device locks at %v, after day 9", lock)
	}
	slots, _ := w.ladder(org)
	end := t0.Add(14*day + time.Hour)
	for s, env := range slots {
		if at := w.verify(org, env); at.After(end) || s.After(end) {
			t.Fatalf("a stored rung reaches past day 14 + 1 h: slot %v, issued %v", s, at)
		}
	}
}

// TestLadderDeferralBound (plan M4c.2 decision 24): the largest deferral the stored rungs can yield under the agent's
// rule is N periods (less one second each), with N = ⌈H_org / S⌉ + 1 ≤ 8; an organization without a ladder yields
// none.
func TestLadderDeferralBound(t *testing.T) {
	const h = 14 * day // H, written out independently of the code
	for _, c := range []struct {
		name        string
		development bool
		period      int
		warn        []int
		spacing     time.Duration // S, written out; 0: no ladder
		g, u        time.Duration
		wantN       int
	}{
		{"production 7/[3]", false, 7, []int{3}, 2 * day, grid, day, 8},
		{"production 30/[3,1]", false, 30, []int{3, 1}, 7 * day, grid, day, 3},
		{"production 7/[6]", false, 7, []int{6}, 12 * time.Hour, grid, day, 8},
		// The development no-ladder setting is 7/[6] (gap one switch day); the plan's 2/[1] cannot be stored.
		{"development 7/[6]", true, 7, []int{6}, 0, time.Minute, time.Minute, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newLadderWorld(t, c.development, false)
			org := w.org(true, c.period, c.warn)
			p := time.Duration(c.period) * c.u
			steps := 60
			n, dMax := 0, time.Duration(0)
			if c.spacing > 0 {
				hOrg := min(h, 7*c.spacing)
				n = int((hOrg+c.spacing-1)/c.spacing) + 1
				dMax = time.Duration(n) * p
				if n > 8 || dMax > 8*p || n != c.wantN {
					t.Fatalf("N = %d, D_max = %v", n, dMax)
				}
				steps = int(c.spacing / c.g)
			}
			t0 := w.l.Slot(time.Now())
			var largest time.Duration
			for j := 0; j <= steps; j++ {
				w.setNow(t0.Add(time.Duration(j) * c.g))
				if err := w.cache.DeleteTicketLadder(w.ctx, org); err != nil {
					t.Fatal(err)
				}
				w.mustTopUp()
				slots, _ := w.ladder(org)
				var rungs []time.Time
				byAt := map[int64][]byte{}
				for _, env := range slots {
					at := w.verify(org, env)
					if _, ok := byAt[at.Unix()]; !ok {
						rungs = append(rungs, at)
						byAt[at.Unix()] = env
					}
				}
				slices.SortFunc(rungs, func(a, b time.Time) int { return a.Compare(b) })
				dev := &agentDMS{held: time.Unix(0, 0)}
				// Each rung is handed one second before the count reaches the period; an accepted one resets it.
				var deferral time.Duration
				for _, r := range rungs {
					if dev.offer(w, org, byAt[r.Unix()], time.Time{}) {
						deferral += p - time.Second
					}
				}
				if deferral > dMax {
					t.Fatalf("R = %v: deferral %v above D_max %v", w.now, deferral, dMax)
				}
				largest = max(largest, deferral)
			}
			if want := time.Duration(n) * (p - time.Second); largest != want {
				t.Fatalf("largest deferral %v, want %v", largest, want)
			}
		})
	}
}
