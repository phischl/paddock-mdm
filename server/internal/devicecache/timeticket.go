package devicecache

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/valkey-io/valkey-go"

	"github.com/phischl/paddock-mdm/pkg/dsse"
)

func ticketKey(org uuid.UUID) string { return "tt:" + org.String() }

func ladderKey(org uuid.UUID) string { return "tt:" + org.String() + ":ladder" }

func ticketMetaKey(org uuid.UUID) string { return "tts:" + org.String() }

const ticketKeysKey = "tts:current"

// Fields of the ladder hash and of the metadata hashes besides the numeric slot fields (plan M4c.2 §6.1).
const (
	fieldKeyVersion = "kv"
	fieldKeyID      = "kid"
	fieldSpacing    = "rs"
	fieldIssuedAt   = "issued_at"
	fieldLadderEnd  = "ladder_end"
)

// TicketLadder is the slot grid of pre-signed time tickets and the keyring that seals them (ADR 0065 decisions 1, 7
// and 12).
type TicketLadder struct {
	// Grid is the slot grid G and the floor of the rung spacing.
	Grid    time.Duration
	Horizon time.Duration
	// Day is the length of one switch day u (24h; development 1m).
	Day time.Duration
	// Keyring nil: no rung is written or served.
	Keyring *LadderKeyring
}

const (
	LadderGrid       = 6 * time.Hour
	LadderHorizon    = 14 * 24 * time.Hour
	DevLadderGrid    = time.Minute
	DevLadderHorizon = time.Hour
	// MaxRungsPerRound bounds the distinct rungs signed in one top-up round (plan M4c.2 decision 6).
	MaxRungsPerRound = 10000
	// HorizonRungs is the number of rung spacings an organization horizon spans at most, so a ladder holds at most
	// HorizonRungs + 1 distinct rungs (plan M4c.2 decision 23).
	HorizonRungs = 7
)

// ErrLadderKeyUnavailable reports that no ladder key is loaded, so no rung can be sealed.
var ErrLadderKeyUnavailable = errors.New("devicecache: time-ticket ladder key unavailable")

// LadderFor returns the development grid (Grid 1m, Horizon 60m, Day 1m) when development is true, else the
// production grid (Grid 6h, Horizon 14d, Day 24h), with keyring.
func LadderFor(development bool, keyring *LadderKeyring) TicketLadder {
	if development {
		return TicketLadder{Grid: DevLadderGrid, Horizon: DevLadderHorizon, Day: time.Minute, Keyring: keyring}
	}
	return TicketLadder{Grid: LadderGrid, Horizon: LadderHorizon, Day: 24 * time.Hour, Keyring: keyring}
}

// withDefaults gives a zero grid the production values.
func (l TicketLadder) withDefaults() TicketLadder {
	if l.Grid <= 0 {
		k := l.Keyring
		l = LadderFor(false, nil)
		l.Keyring = k
	}
	return l
}

// floorUnix is the multiple of step in Unix seconds at or before t. time.Time.Truncate is not used: it rounds
// relative to year 1, which is not the Unix epoch for steps that do not divide a day (plan M4c.2 decision 3).
func floorUnix(t time.Time, step time.Duration) time.Time {
	s := int64(step / time.Second)
	u := t.Unix()
	f := u / s * s
	if f > u {
		f -= s
	}
	return time.Unix(f, 0).UTC()
}

// Slot returns the multiple of l.Grid in Unix seconds at or before t (plan M4c.2 decision 3). A zero TicketLadder
// uses the production grid.
func (l TicketLadder) Slot(t time.Time) time.Time { return floorUnix(t, l.withDefaults().Grid) }

// Wanted returns Slot(now) + k·Grid for k = 0 … horizon/Grid, ascending.
func (l TicketLadder) Wanted(now time.Time, horizon time.Duration) []time.Time {
	l = l.withDefaults()
	first := l.Slot(now)
	n := int(horizon / l.Grid)
	out := make([]time.Time, 0, n+1)
	for k := 0; k <= n; k++ {
		out = append(out, first.Add(time.Duration(k)*l.Grid))
	}
	return out
}

// OrgHorizon returns min(l.Horizon, 7·spacing), the organization horizon H_org (plan M4c.2 decision 23).
func (l TicketLadder) OrgHorizon(spacing time.Duration) time.Duration {
	return min(l.withDefaults().Horizon, HorizonRungs*spacing)
}

// RungSpacing returns the organization's rung spacing S and whether it gets a ladder (plan M4c.2 decision 23): about
// half the time from a ticket to the first warning, on the grid, at most half the horizon; no ladder when even the
// smallest spacing would reach the first warning.
func (l TicketLadder) RungSpacing(periodDays int, warnDays []int) (time.Duration, bool) {
	l = l.withDefaults()
	w := 0
	if len(warnDays) > 0 {
		w = slices.Max(warnDays)
	}
	gap := time.Duration(periodDays-w) * l.Day
	s := min(l.Horizon/2, max(l.Grid, gap/(2*l.Grid)*l.Grid))
	return s, s < gap
}

// RungAt returns the issued_at of the rung due at slot: the multiple of spacing in Unix seconds at or before slot.
func RungAt(slot time.Time, spacing time.Duration) time.Time { return floorUnix(slot, spacing) }

func slotField(slot time.Time) string { return strconv.FormatInt(slot.Unix(), 10) }

// TicketSource says where a served time ticket came from.
type TicketSource string

const (
	TicketIssued TicketSource = "issued"
	TicketRung   TicketSource = "ladder"
	TicketNone   TicketSource = "none"
)

// LadderProblem says why the gateway could not use the due rung (plan M4c.2 decision 7); "" when none.
type LadderProblem string

const (
	LadderRead    LadderProblem = "read"
	LadderOpen    LadderProblem = "open"
	LadderInvalid LadderProblem = "invalid"
)

// ServedTicket is what the gateway returns with a check-in.
type ServedTicket struct {
	Envelope []byte // nil with TicketNone
	Source   TicketSource
	Problem  LadderProblem
}

// PutTimeTicket stores the regular ticket and its issued_at in one MULTI: SET tt:<org>; HSET tts:<org> issued_at;
// PEXPIREAT tts:<org> metaExpiry (plan M4c.2 decisions 19, 20).
func (c *Cache) PutTimeTicket(ctx context.Context, org uuid.UUID, envelope []byte, issuedAt, metaExpiry time.Time) error {
	meta := ticketMetaKey(org)
	if err := c.multi(ctx,
		c.c.B().Set().Key(ticketKey(org)).Value(string(envelope)).Build(),
		c.c.B().Hset().Key(meta).FieldValue().FieldValue(fieldIssuedAt, strconv.FormatInt(issuedAt.Unix(), 10)).Build(),
		c.c.B().Pexpireat().Key(meta).MillisecondsTimestamp(metaExpiry.UnixMilli()).Build(),
	); err != nil {
		return fmt.Errorf("devicecache: put time ticket: %w", err)
	}
	return nil
}

// multi runs cmds in one MULTI … EXEC and returns the first error, including one of a command inside the EXEC.
func (c *Cache) multi(ctx context.Context, cmds ...valkey.Completed) error {
	all := make(valkey.Commands, 0, len(cmds)+2)
	all = append(all, c.c.B().Multi().Build())
	all = append(all, cmds...)
	all = append(all, c.c.B().Exec().Build())
	res := c.c.DoMulti(ctx, all...)
	for _, r := range res {
		if err := r.Error(); err != nil {
			return err
		}
	}
	inner, err := res[len(res)-1].ToArray()
	if err != nil {
		return err
	}
	for _, r := range inner {
		if err := r.Error(); err != nil && !valkey.IsValkeyNil(err) {
			return err
		}
	}
	return nil
}

// TimeTicket returns the envelope the gateway serves at gateway time now (plan M4c.2 decision 7): the newer of the
// regular ticket and the rung due at the earlier of the gateway's and Valkey's clock. It reads nothing else, so the
// gateway needs no knowledge of the organization's settings. The error is non-nil only when GET tt:<org> failed; every
// ladder problem falls back to the regular ticket and is reported in Problem.
func (c *Cache) TimeTicket(ctx context.Context, org uuid.UUID, now time.Time, l TicketLadder) (ServedTicket, error) {
	l = l.withDefaults()
	current := l.Slot(now)
	previous := current.Add(-l.Grid)
	res := c.c.DoMulti(ctx,
		c.c.B().Get().Key(ticketKey(org)).Build(),
		c.c.B().Time().Build(),
		c.c.B().Hget().Key(ladderKey(org)).Field(slotField(current)).Build(),
		c.c.B().Hget().Key(ladderKey(org)).Field(slotField(previous)).Build(),
	)
	regularStr, err := res[0].ToString()
	if err != nil && !valkey.IsValkeyNil(err) {
		return ServedTicket{}, fmt.Errorf("devicecache: time ticket: %w", err)
	}
	var regular []byte
	if err == nil {
		regular = []byte(regularStr)
	}
	rung, problem := c.dueRung(org, now, l, res[1], map[int64]valkey.ValkeyResult{current.Unix(): res[2], previous.Unix(): res[3]})
	return chooseTicket(regular, rung, problem), nil
}

// dueRung opens and checks the rung due at Slot(min(now, Valkey time)); only the current and the previous slot of the
// gateway's clock were read, so a rung after the gateway's slot is never even read (plan M4c.2 decision 7.6).
func (c *Cache) dueRung(org uuid.UUID, now time.Time, l TicketLadder, timeRes valkey.ValkeyResult, read map[int64]valkey.ValkeyResult) (*rungCandidate, LadderProblem) {
	vt, err := valkeyTime(timeRes)
	if err != nil {
		return nil, LadderRead
	}
	due := l.Slot(now)
	if vt.Before(now) {
		due = l.Slot(vt)
	}
	r, ok := read[due.Unix()]
	if !ok {
		return nil, ""
	}
	sealed, err := r.ToString()
	if valkey.IsValkeyNil(err) {
		return nil, ""
	}
	if err != nil {
		return nil, LadderRead
	}
	env, err := l.Keyring.Open(org, due, []byte(sealed))
	if err != nil {
		return nil, LadderOpen
	}
	got, at, err := ticketIssuedAt(env)
	if err != nil || got != org || at.Unix()%int64(l.Grid/time.Second) != 0 || at.After(due) || due.Sub(at) >= l.Horizon/2 {
		return nil, LadderInvalid
	}
	return &rungCandidate{envelope: env, issuedAt: at}, ""
}

type rungCandidate struct {
	envelope []byte
	issuedAt time.Time
}

func valkeyTime(r valkey.ValkeyResult) (time.Time, error) {
	parts, err := r.AsStrSlice()
	if err != nil {
		return time.Time{}, err
	}
	if len(parts) != 2 {
		return time.Time{}, fmt.Errorf("devicecache: TIME returned %d values", len(parts))
	}
	sec, err1 := strconv.ParseInt(parts[0], 10, 64)
	usec, err2 := strconv.ParseInt(parts[1], 10, 64)
	if err := errors.Join(err1, err2); err != nil {
		return time.Time{}, err
	}
	return time.Unix(sec, usec*1000), nil
}

// chooseTicket returns the newer of the regular ticket and the rung; the regular ticket on a tie, and as it is when
// nothing can be parsed.
func chooseTicket(regular []byte, rung *rungCandidate, problem LadderProblem) ServedTicket {
	if rung == nil {
		if regular == nil {
			return ServedTicket{Source: TicketNone, Problem: problem}
		}
		return ServedTicket{Envelope: regular, Source: TicketIssued, Problem: problem}
	}
	if regular != nil {
		if _, at, err := ticketIssuedAt(regular); err == nil && !rung.issuedAt.After(at) {
			return ServedTicket{Envelope: regular, Source: TicketIssued}
		}
	}
	return ServedTicket{Envelope: rung.envelope, Source: TicketRung}
}

// ticketIssuedAt parses organization_id and issued_at of an envelope without verifying it (plan M4c.2 decision 8):
// the server's own data, read only to pick the newer ticket. It must stay unexported in this package, so an
// unverified parser never becomes reachable from agent code.
func ticketIssuedAt(envelope []byte) (uuid.UUID, time.Time, error) {
	_, payload, err := dsse.Decode(envelope)
	if err != nil {
		return uuid.Nil, time.Time{}, err
	}
	var t struct {
		OrganizationID string    `json:"organization_id"`
		IssuedAt       time.Time `json:"issued_at"`
	}
	if err := json.Unmarshal(payload, &t); err != nil {
		return uuid.Nil, time.Time{}, err
	}
	org, err := uuid.Parse(t.OrganizationID)
	if err != nil {
		return uuid.Nil, time.Time{}, err
	}
	if t.IssuedAt.IsZero() {
		return uuid.Nil, time.Time{}, errors.New("devicecache: time ticket without issued_at")
	}
	return org, t.IssuedAt, nil
}

// LadderState is what the compiler needs for a top-up. KeyVersion is 0, KeyID "" and RungSpacing 0 when absent.
type LadderState struct {
	KeyVersion  int
	KeyID       string
	RungSpacing time.Duration
	Slots       []time.Time // ascending; non-numeric fields are skipped
}

// TicketLadderState reads kv, kid, rs and the slots of the organization's ladder in one round trip.
func (c *Cache) TicketLadderState(ctx context.Context, org uuid.UUID) (LadderState, error) {
	key := ladderKey(org)
	res := c.c.DoMulti(ctx,
		c.c.B().Hget().Key(key).Field(fieldKeyVersion).Build(),
		c.c.B().Hget().Key(key).Field(fieldKeyID).Build(),
		c.c.B().Hget().Key(key).Field(fieldSpacing).Build(),
		c.c.B().Hkeys().Key(key).Build(),
	)
	var st LadderState
	var vals [3]string
	for i := range vals {
		v, err := res[i].ToString()
		if err != nil && !valkey.IsValkeyNil(err) {
			return LadderState{}, fmt.Errorf("devicecache: ladder state: %w", err)
		}
		vals[i] = v
	}
	st.KeyVersion, _ = strconv.Atoi(vals[0])
	st.KeyID = vals[1]
	if rs, err := strconv.ParseInt(vals[2], 10, 64); err == nil {
		st.RungSpacing = time.Duration(rs) * time.Second
	}
	fields, err := res[3].AsStrSlice()
	if err != nil {
		return LadderState{}, fmt.Errorf("devicecache: ladder state: %w", err)
	}
	st.Slots = slotsOf(fields)
	return st, nil
}

func slotsOf(fields []string) []time.Time {
	var slots []time.Time
	for _, f := range fields {
		if u, err := strconv.ParseInt(f, 10, 64); err == nil {
			slots = append(slots, time.Unix(u, 0).UTC())
		}
	}
	slices.SortFunc(slots, func(a, b time.Time) int { return a.Compare(b) })
	return slots
}

// LadderWrite is one organization's write of a top-up round.
type LadderWrite struct {
	KeyVersion  int
	RungSpacing time.Duration // written as rs
	// Slots maps a slot to the plain DSSE envelope of the rung due at it (issued_at == RungAt(slot, RungSpacing));
	// sealed per slot inside WriteTicketLadder.
	Slots map[time.Time][]byte
	// End is the greatest slot of the ladder after the write (existing slots included for an add).
	End time.Time
	// Replace deletes the old hash in the same MULTI (rebuild, plan M4c.2 decision 21).
	Replace    bool
	MetaExpiry time.Time
}

// WriteTicketLadder seals every slot value with l.Keyring and writes them in one MULTI: [DEL ladder]; HSET ladder kv
// kid rs slots…; PEXPIREAT ladder End+Grid; HSET tts:<org> ladder_end kv kid rs; PEXPIREAT tts:<org> MetaExpiry; EXEC.
// A rebuild therefore replaces the old ladder without a moment in between in which none is readable. Returns
// ErrLadderKeyUnavailable when l.Keyring is nil.
func (c *Cache) WriteTicketLadder(ctx context.Context, org uuid.UUID, l TicketLadder, w LadderWrite) error {
	l = l.withDefaults()
	if l.Keyring == nil {
		return ErrLadderKeyUnavailable
	}
	key, meta := ladderKey(org), ticketMetaKey(org)
	kv, kid, rs := strconv.Itoa(w.KeyVersion), l.Keyring.KeyID(), strconv.FormatInt(int64(w.RungSpacing/time.Second), 10)
	hset := c.c.B().Hset().Key(key).FieldValue().FieldValue(fieldKeyVersion, kv).FieldValue(fieldKeyID, kid).FieldValue(fieldSpacing, rs)
	for slot, env := range w.Slots {
		sealed, err := l.Keyring.seal(org, slot, env)
		if err != nil {
			return err
		}
		hset = hset.FieldValue(slotField(slot), string(sealed))
	}
	var cmds []valkey.Completed
	if w.Replace {
		cmds = append(cmds, c.c.B().Del().Key(key).Build())
	}
	cmds = append(cmds,
		hset.Build(),
		c.c.B().Pexpireat().Key(key).MillisecondsTimestamp(w.End.Add(l.Grid).UnixMilli()).Build(),
		c.c.B().Hset().Key(meta).FieldValue().FieldValue(fieldLadderEnd, slotField(w.End)).FieldValue(fieldKeyVersion, kv).
			FieldValue(fieldKeyID, kid).FieldValue(fieldSpacing, rs).Build(),
		c.c.B().Pexpireat().Key(meta).MillisecondsTimestamp(w.MetaExpiry.UnixMilli()).Build(),
	)
	if err := c.multi(ctx, cmds...); err != nil {
		return fmt.Errorf("devicecache: write time-ticket ladder: %w", err)
	}
	return nil
}

// PruneTicketLadder removes past slots of the organization's ladder; a no-op without slots.
func (c *Cache) PruneTicketLadder(ctx context.Context, org uuid.UUID, slots []time.Time) error {
	if len(slots) == 0 {
		return nil
	}
	fields := make([]string, len(slots))
	for i, s := range slots {
		fields[i] = slotField(s)
	}
	if err := c.c.Do(ctx, c.c.B().Hdel().Key(ladderKey(org)).Field(fields...).Build()).Error(); err != nil {
		return fmt.Errorf("devicecache: prune time-ticket ladder: %w", err)
	}
	return nil
}

// DeleteTicketLadder deletes the organization's ladder and its ladder metadata, keeping the regular ticket's
// issued_at (plan M4c.2 decision 18).
func (c *Cache) DeleteTicketLadder(ctx context.Context, org uuid.UUID) error {
	if err := c.multi(ctx,
		c.c.B().Del().Key(ladderKey(org)).Build(),
		c.c.B().Hdel().Key(ticketMetaKey(org)).Field(fieldLadderEnd, fieldKeyVersion, fieldKeyID, fieldSpacing).Build(),
	); err != nil {
		return fmt.Errorf("devicecache: delete time-ticket ladder: %w", err)
	}
	return nil
}

// PutTimeTicketKeys records the newest Transit key version and the current ladder key identifier in tts:current.
func (c *Cache) PutTimeTicketKeys(ctx context.Context, keyVersion int, keyID string) error {
	if err := c.c.Do(ctx, c.c.B().Hset().Key(ticketKeysKey).FieldValue().FieldValue(fieldKeyVersion, strconv.Itoa(keyVersion)).
		FieldValue(fieldKeyID, keyID).Build()).Error(); err != nil {
		return fmt.Errorf("devicecache: put time-ticket keys: %w", err)
	}
	return nil
}

// TimeTicketStatus is what the stall probe reads; a zero time or value means absent.
type TimeTicketStatus struct {
	IssuedAt time.Time // tts:<org> issued_at
	// LadderEnd is the greatest numeric field of the ladder itself, so a lost ladder with surviving metadata reads as
	// absent.
	LadderEnd   time.Time
	KeyVersion  int           // tts:<org> kv
	KeyID       string        // tts:<org> kid
	RungSpacing time.Duration // tts:<org> rs
}

// TimeTicketStatus reads the organization's metadata and its ladder's slot fields, never ticket content.
func (c *Cache) TimeTicketStatus(ctx context.Context, org uuid.UUID) (TimeTicketStatus, error) {
	res := c.c.DoMulti(ctx,
		c.c.B().Hgetall().Key(ticketMetaKey(org)).Build(),
		c.c.B().Hkeys().Key(ladderKey(org)).Build(),
	)
	m, err1 := res[0].AsStrMap()
	fields, err2 := res[1].AsStrSlice()
	if err := errors.Join(err1, err2); err != nil {
		return TimeTicketStatus{}, fmt.Errorf("devicecache: time-ticket status: %w", err)
	}
	var st TimeTicketStatus
	if u, err := strconv.ParseInt(m[fieldIssuedAt], 10, 64); err == nil {
		st.IssuedAt = time.Unix(u, 0).UTC()
	}
	st.KeyVersion, _ = strconv.Atoi(m[fieldKeyVersion])
	st.KeyID = m[fieldKeyID]
	if rs, err := strconv.ParseInt(m[fieldSpacing], 10, 64); err == nil {
		st.RungSpacing = time.Duration(rs) * time.Second
	}
	if slots := slotsOf(fields); len(slots) > 0 {
		st.LadderEnd = slots[len(slots)-1]
	}
	return st, nil
}

// TimeTicketKeys returns tts:current; zero values when absent.
func (c *Cache) TimeTicketKeys(ctx context.Context) (keyVersion int, keyID string, err error) {
	m, err := c.c.Do(ctx, c.c.B().Hgetall().Key(ticketKeysKey).Build()).AsStrMap()
	if err != nil {
		return 0, "", fmt.Errorf("devicecache: time-ticket keys: %w", err)
	}
	keyVersion, _ = strconv.Atoi(m[fieldKeyVersion])
	return keyVersion, m[fieldKeyID], nil
}
