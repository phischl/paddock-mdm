package apply

import (
	"context"
	"encoding/json"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/phischl/paddock-mdm/agent/internal/reconcile"
	"github.com/phischl/paddock-mdm/pkg/bundle"
	"github.com/phischl/paddock-mdm/pkg/policy"
	"github.com/phischl/paddock-mdm/pkg/protocol"
)

// Backoff and cap of failing triggers (plan M22 decisions 75 and 83).
const (
	TriggerRetryBase          = 5 * time.Minute
	TriggerRetryMax           = 24 * time.Hour
	TriggerRemovalMaxFailures = 10
)

// IsSecurityTrigger reports whether t is in the closed set of plan M22 decision 83, whose removal triggers are
// retried without limit: a withdrawn certificate, an old dconf lock or a loaded drop-in must not stay in force.
func IsSecurityTrigger(t string) bool {
	switch t {
	case policy.TriggerSystemdDaemonReload, policy.TriggerUpdateCACertificates, policy.TriggerDconfUpdate:
		return true
	}
	return false
}

// WithClock sets the clock of the trigger backoff (default time.Now).
func (a *Applier) WithClock(now func() time.Time) *Applier {
	a.now = now
	return a
}

// TriggersDue reports a pending trigger that a drift pass may run now (plan M22 decision 75); the drift loop runs
// the trigger pass for it even when nothing drifted.
func (a *Applier) TriggersDue() bool {
	m, now := a.file.Managed, a.now()
	return slices.ContainsFunc(m.PendingTriggers, func(t string) bool { return m.Due(t, now, TriggerRetryMax) })
}

// triggerSnapshot is the trigger state of managed.json at the start of a pass: the triggers of each managed file and
// the removal records, for the drop notes of plan M22 decision 77.
type triggerSnapshot struct {
	Files   map[string][]string
	Removed map[string][]string
}

func (a *Applier) snapshot() triggerSnapshot {
	clone := func(in map[string][]string) map[string][]string {
		out := make(map[string][]string, len(in))
		for k, v := range in {
			out[k] = slices.Clone(v)
		}
		return out
	}
	return triggerSnapshot{Files: clone(a.file.Managed.Triggers), Removed: clone(a.file.Managed.Removed)}
}

// runTriggers is the trigger pass of plan M22 decisions 10–12 and 73–83. In an apply pass it drops the pending
// triggers no file and no removal record names any more; it then runs every pending trigger once in the order of
// decision 10 — in a drift pass only those whose backoff ended. A trigger that exits 0, or whose unit no longer
// exists, leaves pending; a failed one backs off and fails every file resource of b that names it and every removal
// record that holds it, unless it is a removal trigger outside the security set that reached
// TriggerRemovalMaxFailures, which is dropped. A run cut off by the agent's stop ends the pass and changes nothing.
func (a *Applier) runTriggers(ctx context.Context, b *bundle.Bundle, rep *Report, before triggerSnapshot, applyPass bool) {
	m := a.file.Managed
	if len(m.PendingTriggers) == 0 {
		return
	}
	now := a.now()
	var files []bundle.Resource
	var named, paths []string
	for _, r := range b.Resources {
		if r.Type != bundle.TypeFile {
			continue
		}
		files = append(files, r)
		named = append(named, a.file.Triggers(r)...)
		var s bundle.FileSpec
		if json.Unmarshal(r.Spec, &s) == nil {
			paths = append(paths, s.Path)
		}
	}
	// Only a pass with a bundle that arrived prunes: a drift pass may run on an older cached bundle than the one whose
	// write made a trigger pending (a stop before the trigger pass), and must not drop what that newer bundle named.
	if applyPass {
		dropped, err := m.PruneTriggers(named, paths)
		if err != nil {
			slog.ErrorContext(ctx, "recording dropped triggers failed", "error", err)
		}
		for _, t := range dropped {
			slog.WarnContext(ctx, "pending trigger dropped; no managed file names it", "trigger", t)
		}
		noteDropped(rep, dropped, before)
	}
	steps := reconcile.OrderTriggers(m.PendingTriggers)
	var valid []string
	for _, st := range steps {
		valid = append(valid, st.Covers...)
	}
	// Only a tampered managed.json holds a trigger the policy refuses; it is dropped, never run.
	if err := m.RemovePending(slices.DeleteFunc(slices.Clone(m.PendingTriggers), func(t string) bool { return slices.Contains(valid, t) })...); err != nil {
		slog.ErrorContext(ctx, "dropping refused triggers failed", "error", err)
	}
	namers := func(t string) []string {
		var ids []string
		for _, r := range files {
			if slices.Contains(a.file.Triggers(r), t) {
				ids = append(ids, r.ID)
			}
		}
		return ids
	}
	holders := func(ts ...string) []string {
		var out []string
		for _, p := range slices.Sorted(maps.Keys(m.Removed)) {
			if slices.ContainsFunc(m.Removed[p], func(t string) bool { return slices.Contains(ts, t) }) {
				out = append(out, p)
			}
		}
		return out
	}
	reporters := func(ts []string) []string {
		var ids []string
		for _, t := range ts {
			ids = append(ids, namers(t)...)
		}
		for _, p := range holders(ts...) {
			ids = append(ids, "file:"+p)
		}
		return ids
	}
	for _, st := range steps {
		if !applyPass && !allDue(m, st.Covers, now) {
			continue
		}
		started := a.now()
		runErr := reconcile.RunTrigger(ctx, a.sys, st.Trigger)
		if unit, ok := strings.CutPrefix(st.Trigger, policy.TriggerRestartUnit); ok {
			a.actions.Record([]string{unit}, started, a.now())
		}
		if runErr != nil && ctx.Err() != nil {
			// The agent is stopping: no failure, backoff or cap count; the trigger stays pending for the next start.
			return
		}
		if runErr == nil {
			ids := reporters(st.Covers)
			if err := m.RemovePending(st.Covers...); err != nil {
				slog.ErrorContext(ctx, "recording a finished trigger failed", "trigger", st.Trigger, "error", err)
			}
			if !applyPass {
				rep.corrected(ids...)
			}
			continue
		}
		if a.unitAbsent(ctx, rep, st, files, holders, reporters, applyPass) {
			continue
		}
		slog.WarnContext(ctx, "trigger failed; retrying after its backoff", "trigger", st.Trigger, "error", runErr)
		for _, t := range st.Covers {
			if err := m.Failed(t, now, TriggerRetryBase, TriggerRetryMax); err != nil {
				slog.ErrorContext(ctx, "recording a failed trigger failed", "trigger", t, "error", err)
			}
		}
		for _, t := range st.Covers {
			msg := "trigger_failed: " + t
			for _, id := range namers(t) {
				rep.failTrigger(id, msg)
			}
			recs := holders(t)
			if len(recs) > 0 && !IsSecurityTrigger(t) && m.Retry[t].Failures >= TriggerRemovalMaxFailures {
				if err := m.RemovePending(t); err != nil {
					slog.ErrorContext(ctx, "dropping an exhausted trigger failed", "trigger", t, "error", err)
				}
				slog.WarnContext(ctx, "removal trigger dropped after its last retry", "trigger", t)
				for _, p := range recs {
					if applyPass {
						rep.note("file:"+p, "trigger_dropped: retries_exhausted: "+t, true)
					} else {
						rep.corrected("file:" + p)
					}
				}
				continue
			}
			for _, p := range recs {
				rep.failTrigger("file:"+p, msg)
			}
		}
	}
}

// allDue reports whether every trigger of a step may run in a drift pass.
func allDue(m *reconcile.Managed, ts []string, now time.Time) bool {
	return !slices.ContainsFunc(ts, func(t string) bool { return !m.Due(t, now, TriggerRetryMax) })
}

// unitAbsent ends a failed unit step whose unit systemd no longer knows (plan M22 decision 82): its triggers leave
// pending as on success and are reported as dropped, not failed. It reports whether it did.
func (a *Applier) unitAbsent(ctx context.Context, rep *Report, st reconcile.TriggerStep, files []bundle.Resource,
	holders func(...string) []string, reporters func([]string) []string, applyPass bool) bool {
	unit, ok := strings.CutPrefix(st.Trigger, policy.TriggerRestartUnit)
	if !ok {
		if unit, ok = strings.CutPrefix(st.Trigger, policy.TriggerReloadUnit); !ok {
			return false
		}
	}
	absent, err := reconcile.UnitAbsent(ctx, a.sys, unit)
	if err != nil || !absent {
		return false
	}
	m := a.file.Managed
	ids := reporters(st.Covers)
	recs := map[string][]string{}
	for _, p := range holders(st.Covers...) {
		recs[p] = slices.DeleteFunc(slices.Clone(m.Removed[p]), func(t string) bool { return !slices.Contains(st.Covers, t) })
	}
	if err := m.RemovePending(st.Covers...); err != nil {
		slog.ErrorContext(ctx, "recording a trigger of a missing unit failed", "trigger", st.Trigger, "error", err)
	}
	for _, t := range st.Covers {
		slog.InfoContext(ctx, "unit trigger dropped; the unit does not exist", "trigger", t)
	}
	for _, r := range files {
		if ts := slices.DeleteFunc(slices.Clone(st.Covers), func(t string) bool { return !slices.Contains(a.file.Triggers(r), t) }); len(ts) > 0 {
			rep.note(r.ID, "trigger_dropped: unit_absent: "+strings.Join(ts, ", "), false)
		}
	}
	for _, p := range slices.Sorted(maps.Keys(recs)) {
		rep.note("file:"+p, "trigger_dropped: unit_absent: "+strings.Join(recs[p], ", "), true)
	}
	if !applyPass {
		rep.corrected(ids...)
	}
	return true
}

// noteDropped adds the note "trigger_dropped: <t1>, <t2>" to the outcome of every file whose triggers or removal
// record named a dropped trigger at the start of the pass (plan M22 decision 77).
func noteDropped(rep *Report, dropped []string, before triggerSnapshot) {
	if len(dropped) == 0 {
		return
	}
	byPath := map[string][]string{}
	for _, src := range []map[string][]string{before.Files, before.Removed} {
		for p, ts := range src {
			for _, t := range ts {
				if slices.Contains(dropped, t) && !slices.Contains(byPath[p], t) {
					byPath[p] = append(byPath[p], t)
				}
			}
		}
	}
	for _, p := range slices.Sorted(maps.Keys(byPath)) {
		slices.Sort(byPath[p])
		rep.note("file:"+p, "trigger_dropped: "+strings.Join(byPath[p], ", "), false)
	}
}

// failTrigger reports resource id failed with message unless it failed already: its applied outcome turns into a
// failure, and a resource without an outcome in this pass gets one.
func (r *Report) failTrigger(id, message string) {
	i := slices.IndexFunc(r.Resources, func(o protocol.BundleAppliedResource) bool { return o.ID == id })
	if i < 0 {
		r.fail(id, message)
		return
	}
	if r.Resources[i].Status == protocol.ResourceFailed {
		return
	}
	r.Resources[i] = protocol.BundleAppliedResource{ID: id, Status: protocol.ResourceFailed, Message: message}
	r.Errors = append(r.Errors, ResourceError{ID: id, Message: message})
}

// note appends an informational note to the applied outcome of resource id (plan M22 decision 77); with add, a
// resource without an outcome gets an applied one. A note never changes a status, Errors or Changed.
func (r *Report) note(id, note string, add bool) {
	i := slices.IndexFunc(r.Resources, func(o protocol.BundleAppliedResource) bool { return o.ID == id })
	switch {
	case i < 0 && add:
		r.Resources = append(r.Resources, protocol.BundleAppliedResource{ID: id, Status: protocol.ResourceApplied, Message: note})
	case i < 0 || r.Resources[i].Status != protocol.ResourceApplied:
	case r.Resources[i].Message == "":
		r.Resources[i].Message = note
	default:
		r.Resources[i].Message += "; " + note
	}
}

// corrected adds resource IDs to ChangedIDs once, so that a drift pass reports a fixed trigger as drift corrected
// (plan M22 decision 77).
func (r *Report) corrected(ids ...string) {
	for _, id := range ids {
		if !slices.Contains(r.ChangedIDs, id) {
			r.ChangedIDs = append(r.ChangedIDs, id)
		}
	}
}
