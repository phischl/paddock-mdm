package compiler

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strconv"
	"time"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/pkg/bundle"
	"github.com/phischl/paddock-mdm/pkg/dsse"
	"github.com/phischl/paddock-mdm/pkg/timeticket"
	"github.com/phischl/paddock-mdm/server/internal/adapters/postgres/pgstore"
	"github.com/phischl/paddock-mdm/server/internal/devicecache"
	"github.com/phischl/paddock-mdm/server/internal/domain/revocation"
	"github.com/phischl/paddock-mdm/server/internal/platform/db"
	"github.com/phischl/paddock-mdm/server/internal/principal"
)

// TimeTicketKey is the Transit key that signs time tickets (plan M4c decision 14).
const TimeTicketKey = "time-ticket"

func timeTicketKeyID(version int) string { return TimeTicketKey + ":v" + strconv.Itoa(version) }

// timeTicketKeys returns every version of the time-ticket public key, oldest first, for the keys object of v2
// bundles.
func timeTicketKeys(ctx context.Context, r KeyReader) ([]bundle.SigningKey, error) {
	keys, err := r.PublicKeys(ctx, TimeTicketKey)
	if err != nil {
		return nil, fmt.Errorf("time-ticket public keys: %w", err)
	}
	versions := make([]int, 0, len(keys))
	for v := range keys {
		versions = append(versions, v)
	}
	sort.Ints(versions)
	out := make([]bundle.SigningKey, len(versions))
	for i, v := range versions {
		out[i] = bundle.SigningKey{KeyID: timeTicketKeyID(v), PublicKey: base64.StdEncoding.EncodeToString(keys[v])}
	}
	return out, nil
}

// loadDMS returns the dead man's switch of the context's organization for v2 bundles (plan M4c decision 15); without
// settings it is off.
func loadDMS(ctx context.Context, q *pgstore.Queries) (*bundle.DMS, error) {
	s, err := q.GetDMSSettings(ctx)
	if db.IsNoRows(err) {
		return &bundle.DMS{PeriodDays: revocation.DefaultPeriodDays, WarnDays: revocation.DefaultWarnDays}, nil
	}
	if err != nil {
		return nil, err
	}
	warn := make([]int, len(s.WarnDays))
	for i, d := range s.WarnDays {
		warn[i] = int(d)
	}
	return &bundle.DMS{Enabled: s.Enabled, PeriodDays: int(s.PeriodDays), WarnDays: warn}, nil
}

// RunTimeTickets issues a time ticket for every organization at start and then every timeticket.Interval (or
// Config.TicketInterval) until ctx ends: {organization_id, issued_at} signed with time-ticket into tt:<organization_id>, which the gateway returns
// with every check-in. Each round then tops up the time-ticket ladder; neither failure skips the other (plan M4c.2
// decision 5).
func (c *Compiler) RunTimeTickets(ctx context.Context) {
	for {
		if err := c.IssueTimeTickets(ctx); err != nil && ctx.Err() == nil {
			slog.WarnContext(ctx, "issuing time tickets failed; retrying", "error", err)
		}
		if err := c.TopUpTicketLadders(ctx); err != nil && ctx.Err() == nil {
			slog.WarnContext(ctx, "topping up the time-ticket ladder failed; retrying", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(c.ticketInterval()):
		}
	}
}

func (c *Compiler) ticketInterval() time.Duration {
	if c.cfg.TicketInterval > 0 {
		return c.cfg.TicketInterval
	}
	return timeticket.Interval
}

// IssueTimeTickets signs one ticket per organization in one batch and stores them.
func (c *Compiler) IssueTimeTickets(ctx context.Context) error {
	orgs, err := c.pool.OrganizationIDs(principal.With(ctx, principal.Principal{Kind: principal.KindSystem}))
	if err != nil || len(orgs) == 0 {
		return err
	}
	now := c.now().UTC().Truncate(time.Second)
	payloads := make([][]byte, len(orgs))
	pae := make([][]byte, len(orgs))
	for i, org := range orgs {
		if payloads[i], err = timeticket.Encode(timeticket.Ticket{OrganizationID: org.String(), IssuedAt: now}); err != nil {
			return err
		}
		pae[i] = dsse.PAE(timeticket.PayloadType, payloads[i])
	}
	sigs, err := c.signer.SignBatch(ctx, TimeTicketKey, pae)
	if err != nil {
		return err
	}
	for i, org := range orgs {
		env, err := dsse.New(timeticket.PayloadType, payloads[i], dsse.Signature{
			KeyID: timeTicketKeyID(sigs[i].KeyVersion), Sig: base64.StdEncoding.EncodeToString(sigs[i].Value),
		}).Encode()
		if err != nil {
			return err
		}
		if err := c.cache.PutTimeTicket(ctx, org, env, now, now.Add(c.cfg.TicketLadder.Horizon+c.cfg.TicketLadder.Grid)); err != nil {
			return err
		}
	}
	return nil
}

// ladderSettings reads whether the context's organization is laddered (switch on and room for a rung, plan M4c.2
// decision 4) and its rung spacing, in one read-only snapshot. An organization that is being deleted is not laddered.
func (c *Compiler) ladderSettings(ctx context.Context) (laddered bool, spacing time.Duration, err error) {
	var dms *bundle.DMS
	err = c.pool.InOrgSnapshot(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		var err error
		dms, err = loadDMS(ctx, q)
		return err
	})
	if db.IsOrganizationUnavailable(err) {
		return false, 0, nil
	}
	if err != nil {
		return false, 0, fmt.Errorf("read the dead man's switch: %w", err)
	}
	spacing, ok := c.cfg.TicketLadder.RungSpacing(dms.PeriodDays, dms.WarnDays)
	return dms.Enabled && ok, spacing, nil
}

// dropLadderIfOff deletes the organization's ladder when it is not laddered (plan M4c.2 decision 18). compileOrg calls
// it for organization-wide state changes before any Transit call, so turning the switch off removes the pre-signed
// tickets within seconds, also while OpenBao is sealed.
func (c *Compiler) dropLadderIfOff(ctx context.Context, org uuid.UUID) error {
	laddered, _, err := c.ladderSettings(ctx)
	if err != nil {
		return err
	}
	if laddered {
		return nil
	}
	return c.cache.DeleteTicketLadder(ctx, org)
}

// ladderOrg is one laddered organization of a top-up round.
type ladderOrg struct {
	org     uuid.UUID
	spacing time.Duration
	rebuild bool
	// spacingChanged marks a rebuild for a changed rung spacing; those go before key rebuilds.
	spacingChanged bool
	// fill are the slots this round wants to write, kept are the stored slots that stay.
	fill, kept []time.Time
	// rungs are the distinct issued_at of fill, ascending.
	rungs []time.Time
	// signed are the rungs the budget admitted.
	signed map[time.Time]bool
}

// rungRef is one distinct rung to sign.
type rungRef struct {
	org      uuid.UUID
	issuedAt time.Time
}

// TopUpTicketLadders keeps the ladder of every laddered organization (plan M4c.2 decisions 4–6) and deletes it for
// every other organization. Deletion and pruning come first and need neither OpenBao nor the ladder key; without them
// the round signs nothing and returns ErrLadderKeyUnavailable or the Transit error.
func (c *Compiler) TopUpTicketLadders(ctx context.Context) error {
	orgs, err := c.pool.OrganizationIDs(principal.With(ctx, principal.Principal{Kind: principal.KindSystem}))
	if err != nil {
		return err
	}
	l := c.cfg.TicketLadder
	now := c.now().UTC()
	kv, kvErr := c.latestTicketKeyVersion(ctx)
	signing := kvErr == nil && l.Keyring != nil
	var errs []error
	var todo []*ladderOrg
	for _, org := range orgs {
		o, err := c.prepareLadder(systemContext(ctx, org), org, l, now, kv, signing)
		if err != nil {
			errs = append(errs, fmt.Errorf("organization %s: %w", org, err))
			continue
		}
		if o != nil {
			todo = append(todo, o)
		}
	}
	switch {
	case kvErr != nil:
		return errors.Join(append(errs, fmt.Errorf("time-ticket key version: %w", kvErr))...)
	case l.Keyring == nil:
		return errors.Join(append(errs, devicecache.ErrLadderKeyUnavailable)...)
	}
	refs := selectRungs(todo, c.ladderBudget)
	envs, err := c.signRungs(ctx, refs, kv)
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	for _, o := range todo {
		if err := c.writeLadder(ctx, o, l, now, kv, envs); err != nil {
			errs = append(errs, fmt.Errorf("organization %s: %w", o.org, err))
		}
	}
	if err := c.cache.PutTimeTicketKeys(ctx, kv, l.Keyring.KeyID()); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// latestTicketKeyVersion returns the newest version of the time-ticket Transit key.
func (c *Compiler) latestTicketKeyVersion(ctx context.Context) (int, error) {
	if c.cfg.Keys == nil {
		return 0, errors.New("no Transit key reader")
	}
	keys, err := c.cfg.Keys.PublicKeys(ctx, TimeTicketKey)
	if err != nil {
		return 0, err
	}
	kv := 0
	for v := range keys {
		kv = max(kv, v)
	}
	if kv == 0 {
		return 0, errors.New("no time-ticket key version")
	}
	return kv, nil
}

// prepareLadder deletes the ladder of an organization that is not laddered, prunes past slots of one that is, and,
// when the round can sign, returns what the organization's ladder needs (plan M4c.2 decision 6 steps 2 and 3).
func (c *Compiler) prepareLadder(ctx context.Context, org uuid.UUID, l devicecache.TicketLadder, now time.Time, kv int, signing bool) (*ladderOrg, error) {
	laddered, spacing, err := c.ladderSettings(ctx)
	if err != nil {
		return nil, err
	}
	if !laddered {
		return nil, c.cache.DeleteTicketLadder(ctx, org)
	}
	st, err := c.cache.TicketLadderState(ctx, org)
	if err != nil {
		return nil, err
	}
	current := l.Slot(now)
	var past, kept []time.Time
	for _, s := range st.Slots {
		if s.Before(current) {
			past = append(past, s)
		} else {
			kept = append(kept, s)
		}
	}
	if err := c.cache.PruneTicketLadder(ctx, org, past); err != nil {
		return nil, err
	}
	if !signing {
		return nil, nil
	}
	o := &ladderOrg{org: org, spacing: spacing, signed: map[time.Time]bool{}}
	o.rebuild = st.KeyVersion != 0 && (st.KeyVersion != kv || st.KeyID != l.Keyring.KeyID() || st.RungSpacing != spacing)
	o.spacingChanged = o.rebuild && st.RungSpacing != spacing
	have := map[int64]bool{}
	if !o.rebuild {
		o.kept = kept
		for _, s := range kept {
			have[s.Unix()] = true
		}
	}
	distinct := map[int64]bool{}
	for _, s := range l.Wanted(now, l.OrgHorizon(spacing)) {
		if have[s.Unix()] {
			continue
		}
		o.fill = append(o.fill, s)
		if r := devicecache.RungAt(s, spacing); !distinct[r.Unix()] {
			distinct[r.Unix()] = true
			o.rungs = append(o.rungs, r)
		}
	}
	return o, nil
}

// selectRungs applies the round's budget of distinct rungs (plan M4c.2 decision 6 step 4): the fill rungs of every
// organization, nearest first, then whole rebuilds, spacing changes before key changes, while they fit.
func selectRungs(todo []*ladderOrg, budget int) []rungRef {
	var fills []rungRef
	byOrg := map[uuid.UUID]*ladderOrg{}
	var rebuilds []*ladderOrg
	for _, o := range todo {
		byOrg[o.org] = o
		if o.rebuild {
			rebuilds = append(rebuilds, o)
			continue
		}
		for _, r := range o.rungs {
			fills = append(fills, rungRef{org: o.org, issuedAt: r})
		}
	}
	sort.Slice(fills, func(i, j int) bool {
		if !fills[i].issuedAt.Equal(fills[j].issuedAt) {
			return fills[i].issuedAt.Before(fills[j].issuedAt)
		}
		return fills[i].org.String() < fills[j].org.String()
	})
	var out []rungRef
	for _, r := range fills {
		if len(out) == budget {
			break
		}
		out = append(out, r)
		byOrg[r.org].signed[r.issuedAt] = true
	}
	sort.Slice(rebuilds, func(i, j int) bool {
		if rebuilds[i].spacingChanged != rebuilds[j].spacingChanged {
			return rebuilds[i].spacingChanged
		}
		return rebuilds[i].org.String() < rebuilds[j].org.String()
	})
	for _, o := range rebuilds {
		if len(out)+len(o.rungs) > budget {
			break
		}
		for _, r := range o.rungs {
			out = append(out, rungRef{org: o.org, issuedAt: r})
			o.signed[r] = true
		}
	}
	return out
}

// signRungs signs every selected rung in one Transit batch; a signature of another key version than kv fails the
// round, so no ladder ever mixes key versions.
func (c *Compiler) signRungs(ctx context.Context, refs []rungRef, kv int) (map[rungRef][]byte, error) {
	envs := make(map[rungRef][]byte, len(refs))
	if len(refs) == 0 {
		return envs, nil
	}
	payloads := make([][]byte, len(refs))
	pae := make([][]byte, len(refs))
	for i, r := range refs {
		var err error
		if payloads[i], err = timeticket.Encode(timeticket.Ticket{OrganizationID: r.org.String(), IssuedAt: r.issuedAt}); err != nil {
			return nil, err
		}
		pae[i] = dsse.PAE(timeticket.PayloadType, payloads[i])
	}
	sigs, err := c.signer.SignBatch(ctx, TimeTicketKey, pae)
	if err != nil {
		return nil, fmt.Errorf("sign the time-ticket ladder: %w", err)
	}
	if len(sigs) != len(refs) {
		return nil, fmt.Errorf("sign the time-ticket ladder: %d signatures for %d rungs", len(sigs), len(refs))
	}
	for i, r := range refs {
		if sigs[i].KeyVersion != kv {
			return nil, fmt.Errorf("sign the time-ticket ladder: key version %d, want %d", sigs[i].KeyVersion, kv)
		}
		env, err := dsse.New(timeticket.PayloadType, payloads[i], dsse.Signature{
			KeyID: timeTicketKeyID(kv), Sig: base64.StdEncoding.EncodeToString(sigs[i].Value),
		}).Encode()
		if err != nil {
			return nil, err
		}
		envs[r] = env
	}
	return envs, nil
}

// writeLadder writes one organization's ladder and then re-reads its switch (plan M4c.2 decision 6 step 6): a switch
// turned off while the round ran, or a re-read that fails, deletes the ladder again, so no ordering with the state
// change handler is needed.
func (c *Compiler) writeLadder(ctx context.Context, o *ladderOrg, l devicecache.TicketLadder, now time.Time, kv int, envs map[rungRef][]byte) error {
	if o.rebuild && len(o.signed) < len(o.rungs) {
		return nil
	}
	slots := map[time.Time][]byte{}
	end := time.Time{}
	for _, s := range o.kept {
		end = later(end, s)
	}
	for _, s := range o.fill {
		r := devicecache.RungAt(s, o.spacing)
		if !o.signed[r] {
			continue
		}
		slots[s] = envs[rungRef{org: o.org, issuedAt: r}]
		end = later(end, s)
	}
	if end.IsZero() {
		return nil
	}
	if err := c.cache.WriteTicketLadder(ctx, o.org, l, devicecache.LadderWrite{KeyVersion: kv, RungSpacing: o.spacing, Slots: slots,
		End: end, Replace: o.rebuild, MetaExpiry: now.Add(l.Horizon + l.Grid)}); err != nil {
		return err
	}
	laddered, err := c.ladderRecheck(ctx, o.org)
	if err != nil {
		return errors.Join(fmt.Errorf("re-read the dead man's switch: %w", err), c.cache.DeleteTicketLadder(ctx, o.org))
	}
	if !laddered {
		return c.cache.DeleteTicketLadder(ctx, o.org)
	}
	return nil
}

func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}
