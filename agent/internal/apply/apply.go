// Package apply applies a verified bundle to the device (plan M2b decisions 9 and 10, M3b decision 6): resources in
// the order hostname (the bundle's hostname section, plan M8h decision 14) → time → file → systemd_unit → updates
// (the bundle's updates section, plan M5b decision 5) → software (the bundle's software section, plan M13a decision
// 26) → login → sudo,
// then the inventory section (plan M5a decision 5) and the watch section (plan M9 decision 40), each independently (an
// error does not stop the others). Right after the file resources, files that left the bundle are removed and the
// triggers of the changed and removed files run (plan M22 decision 10).
package apply

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"

	"github.com/phischl/paddock-mdm/agent/internal/reconcile"
	"github.com/phischl/paddock-mdm/pkg/bundle"
	"github.com/phischl/paddock-mdm/pkg/protocol"
)

// SchemaVersions are the bundle schema versions this agent verifies and applies, reported in every check-in and used
// by the run loop and the self-test alike (plan M3b decision 4).
var SchemaVersions = []int{bundle.SchemaVersion, bundle.SchemaVersion2}

// order is the apply order of resource types: units may depend on files; sudo rights follow the login component
// that resolves their users. The updates, software and hostname sections take the places of their types
// (bundle.TypeUpdates, …); the hostname comes first so that everything after it runs under the device's name.
var order = []string{bundle.TypeHostname, bundle.TypeTime, bundle.TypeFile, bundle.TypeSystemdUnit, bundle.TypeUpdates, bundle.TypeSoftware,
	bundle.TypeLogin, bundle.TypeSudo}

// ResourceError is one entry of Report.Errors.
type ResourceError struct {
	ID      string `json:"id"`
	Message string `json:"message"`
}

// Report is the outcome of an apply; it is the data of the bundle.applied event.
type Report struct {
	Version int64           `json:"version"`
	Changed int             `json:"changed"`
	Errors  []ResourceError `json:"errors"`
	// Mode is protocol.BundleModeEnforce unless the bundle asks for report_only.
	Mode string `json:"mode"`
	// Resources has one outcome per resource in apply order, so the server can tell an applied resource from one it
	// never saw; Errors stays as it was because the audit params read it.
	Resources []protocol.BundleAppliedResource `json:"resources"`
	// ChangedIDs are the resources that changed (not part of the event).
	ChangedIDs []string `json:"-"`
}

// fail records a failed resource in Errors and Resources.
func (r *Report) fail(id, message string) {
	r.Errors = append(r.Errors, ResourceError{ID: id, Message: message})
	r.Resources = append(r.Resources, protocol.BundleAppliedResource{ID: id, Status: protocol.ResourceFailed, Message: message})
}

// Planned is the plan of one resource.
type Planned struct {
	ID      string   `json:"id"`
	Changes []string `json:"changes,omitempty"`
	Error   string   `json:"error,omitempty"`
}

// Applier applies bundles with a set of reconcilers.
type Applier struct {
	sys       reconcile.System
	recs      map[string]reconcile.Reconciler
	updates   *reconcile.Updates
	software  *reconcile.Software
	file      *reconcile.File
	login     *reconcile.Login
	inventory *reconcile.Inventory
	watch     *reconcile.Watch
	hostname  reconcile.HostnameState
}

// WithInventory adds the reconciler of the bundle's inventory section; without it the section is ignored.
func (a *Applier) WithInventory(inv *reconcile.Inventory) *Applier {
	a.inventory = inv
	return a
}

// WithSoftware sets the reconciler of the bundle's software section; without it the applier uses one that never
// removes packages (its server is never reachable).
func (a *Applier) WithSoftware(s *reconcile.Software) *Applier {
	a.software = s
	return a
}

// WithWatch adds the reconciler of the bundle's watch section; without it the section is ignored.
func (a *Applier) WithWatch(w *reconcile.Watch) *Applier {
	a.watch = w
	return a
}

// WithNSSShield tells the login reconciler the agent's own hold of himmelblaud (PDK-983), so that it reports only a
// stop by someone else.
func (a *Applier) WithNSSShield(s *reconcile.NSSShield) *Applier {
	a.login.Shield = s
	return a
}

// WithFileGuard lets the integrity check see the login reconciler's writes of its identity files (plan M5a amendment
// 2026-11-17 f).
func (a *Applier) WithFileGuard(g reconcile.FileGuard) *Applier {
	a.login.Guard = g
	return a
}

// SetPrevious tells the login reconciler the bundle the agent enforced before this start; a report-only bundle wrote
// nothing (plan M5a amendment 2026-11-17 f).
func (a *Applier) SetPrevious(b *bundle.Bundle) {
	if b == nil || b.Mode == bundle.ModeReportOnly {
		a.login.SetPrevious(nil, false)
		return
	}
	var login *bundle.Resource
	if i := slices.IndexFunc(b.Resources, func(r bundle.Resource) bool { return r.Type == bundle.TypeLogin }); i >= 0 {
		login = &b.Resources[i]
	}
	a.login.SetPrevious(login, true)
}

// ConfirmPrevious lets the login reconciler confirm the files that hold the previously enforced renders; the agent
// calls it when it starts to run, after SetPrevious and before the first integrity pass.
func (a *Applier) ConfirmPrevious() { a.login.ConfirmPrevious() }

// New creates an applier for sys; managed is the record of files Paddock wrote, events receives the device events
// of the reconcilers.
func New(sys reconcile.System, managed *reconcile.Managed, events *reconcile.Events) *Applier {
	file := &reconcile.File{Sys: sys, Managed: managed}
	login := &reconcile.Login{Sys: sys, Events: events}
	return &Applier{
		sys:      sys,
		file:     file,
		login:    login,
		updates:  &reconcile.Updates{Sys: sys, Events: events},
		software: &reconcile.Software{Sys: sys, Events: events},
		recs: map[string]reconcile.Reconciler{
			bundle.TypeFile: file, bundle.TypeSystemdUnit: &reconcile.Unit{Sys: sys}, bundle.TypeTime: &reconcile.Time{Sys: sys},
			bundle.TypeLogin: login, bundle.TypeSudo: &reconcile.Sudo{Sys: sys, Events: events},
		},
	}
}

// sorted returns the resources of b in apply order with the updates and hostname sections as resources, filtered by
// keep, and,
// with an inventory reconciler, the inventory section, and with a watch reconciler, the watch section last.
func (a *Applier) sorted(b *bundle.Bundle, keep func(bundle.Resource) bool) []bundle.Resource {
	var out []bundle.Resource
	for _, typ := range order {
		if typ == bundle.TypeUpdates && b.Updates != nil {
			if r, err := bundle.UpdatesResource(*b.Updates); err == nil && keep(r) {
				out = append(out, r)
			}
			continue
		}
		if typ == bundle.TypeSoftware {
			if r, ok := a.softwareResource(b); ok && keep(r) {
				out = append(out, r)
			}
			continue
		}
		if typ == bundle.TypeHostname {
			if b.Hostname != nil {
				if r, err := bundle.HostnameResource(*b.Hostname); err == nil && keep(r) {
					out = append(out, r)
				}
			}
			continue
		}
		for _, r := range b.Resources {
			if r.Type == typ && keep(r) {
				out = append(out, r)
			}
		}
	}
	for _, r := range b.Resources {
		if !slices.Contains(order, r.Type) && keep(r) {
			out = append(out, r) // reported as unsupported
		}
	}
	if a.inventory != nil && b.Inventory != nil {
		if r, err := reconcile.InventoryResource(b.Inventory); err == nil && keep(r) {
			out = append(out, r)
		}
	}
	if a.watch != nil && b.Watch != nil {
		if r, err := bundle.WatchResource(*b.Watch); err == nil && keep(r) {
			out = append(out, r)
		}
	}
	return out
}

// softwareResource is the software section as a resource; without the section, an empty section while the device
// still has files or a record of an earlier one (the compiler omits the section once no package is assigned, and a
// removed source or forbid must not stay in force).
func (a *Applier) softwareResource(b *bundle.Bundle) (bundle.Resource, bool) {
	spec := b.Software
	if spec == nil {
		if !a.software.Residue() {
			return bundle.Resource{}, false
		}
		spec = &bundle.SoftwareSpec{}
	}
	r, err := bundle.SoftwareResource(*spec)
	return r, err == nil
}

// reconciler returns the reconciler of a resource type of bundle b.
func (a *Applier) reconciler(b *bundle.Bundle, typ string) (reconcile.Reconciler, bool) {
	if typ == bundle.TypeHostname {
		return &reconcile.Hostname{Sys: a.sys, HostsManaged: func() bool { return managesHosts(b) }, State: &a.hostname}, true
	}
	if typ == reconcile.InventoryID && a.inventory != nil {
		return a.inventory, true
	}
	if typ == bundle.TypeWatch && a.watch != nil {
		return a.watch, true
	}
	if typ == bundle.TypeUpdates {
		return a.updates, true
	}
	if typ == bundle.TypeSoftware {
		return a.software, true
	}
	rec, ok := a.recs[typ]
	return rec, ok
}

func all(bundle.Resource) bool { return true }

// ErrUnknownResourceType rejects a bundle with a resource type this agent has no reconciler for (plan M3b decision
// 4): such a bundle is not applied at all, not partially.
var ErrUnknownResourceType = errors.New("unknown_resource_type")

// CheckTypes returns ErrUnknownResourceType if b has a resource of a type without reconciler.
func (a *Applier) CheckTypes(b *bundle.Bundle) error {
	for _, r := range b.Resources {
		if _, ok := a.recs[r.Type]; !ok {
			return fmt.Errorf("%w: %s", ErrUnknownResourceType, r.Type)
		}
	}
	return nil
}

// Apply applies every resource of b and removes managed files that are no longer part of it; a report-only bundle
// is planned instead (reportOnly).
func (a *Applier) Apply(ctx context.Context, b *bundle.Bundle) Report {
	if b.Mode == bundle.ModeReportOnly {
		return a.reportOnly(ctx, b)
	}
	r := a.apply(ctx, b, all, true)
	if a.watch != nil && b.Watch == nil {
		a.watch.Forget()
	}
	return r
}

// Limits of the planned changes of one resource in a report-only report (plan M11 decision 9).
const (
	maxChangeLines = 50
	maxChangeBytes = 256
)

// reportOnly reports what applying b would change without changing anything (plan M11 decision 9): status pending
// with the plan lines, applied for a resource without changes, failed for a plan error (Errors stays empty); managed
// files that left the bundle are pending with the line "remove". It goes through Plan only and never reaches a
// reconciler's Apply, EnsureDenyList or removeStale, so every reconciler that sorted returns is covered — also one a
// later release adds.
func (a *Applier) reportOnly(ctx context.Context, b *bundle.Bundle) Report {
	rep := newReport(b)
	for _, p := range a.Plan(ctx, b) {
		switch {
		case p.Error != "":
			// Not in Errors: a plan error of a report-only device is no failed apply and must not count toward a
			// wave's failure rate (plan M11 amendment R6.6).
			rep.Resources = append(rep.Resources, protocol.BundleAppliedResource{ID: p.ID, Status: protocol.ResourceFailed, Message: p.Error})
		case len(p.Changes) > 0:
			changes := p.Changes
			if r, ok := fileResource(b, p.ID); ok {
				changes = append(slices.Clone(changes), triggerLines(a.file.Triggers(r))...)
			}
			rep.Resources = append(rep.Resources, protocol.BundleAppliedResource{ID: p.ID, Status: protocol.ResourcePending, Changes: cutChanges(changes)})
		default:
			rep.Resources = append(rep.Resources, protocol.BundleAppliedResource{ID: p.ID, Status: protocol.ResourceApplied})
		}
	}
	for _, path := range a.stale(b) {
		changes := append([]string{"remove"}, triggerLines(a.file.RemovalTriggers(path))...)
		rep.Resources = append(rep.Resources, protocol.BundleAppliedResource{ID: "file:" + path, Status: protocol.ResourcePending, Changes: changes})
	}
	return rep
}

// triggerLines are the report-only change lines of triggers (plan M22 decision 13).
func triggerLines(triggers []string) []string {
	out := make([]string, 0, len(triggers))
	for _, t := range triggers {
		out = append(out, "trigger "+t)
	}
	return out
}

// fileResource returns the file resource of b with the given ID.
func fileResource(b *bundle.Bundle, id string) (bundle.Resource, bool) {
	i := slices.IndexFunc(b.Resources, func(r bundle.Resource) bool { return r.Type == bundle.TypeFile && r.ID == id })
	if i < 0 {
		return bundle.Resource{}, false
	}
	return b.Resources[i], true
}

// cutChanges bounds plan lines to maxChangeLines lines of at most maxChangeBytes bytes each; the bundle.applied event
// must stay small even for a device whose adoption would change a lot.
func cutChanges(changes []string) []string {
	if len(changes) > maxChangeLines {
		rest := len(changes) - (maxChangeLines - 1)
		changes = append(slices.Clone(changes[:maxChangeLines-1]), fmt.Sprintf("… and %d more", rest))
	}
	out := make([]string, len(changes))
	for i, c := range changes {
		if len(c) > maxChangeBytes {
			c = strings.ToValidUTF8(c[:maxChangeBytes], "")
		}
		out[i] = c
	}
	return out
}

// ApplyResources applies only the resources with the given IDs (drift correction) and runs the pending triggers.
func (a *Applier) ApplyResources(ctx context.Context, b *bundle.Bundle, ids []string) Report {
	return a.apply(ctx, b, func(r bundle.Resource) bool { return slices.Contains(ids, r.ID) }, false)
}

// TriggersPending reports triggers that have not exited 0 yet; the drift pass retries them even when nothing drifted
// (plan M22 decision 12).
func (a *Applier) TriggersPending() bool { return len(a.file.Managed.PendingTriggers) > 0 }

// newReport is the empty report of b.
func newReport(b *bundle.Bundle) Report {
	rep := Report{Version: b.BundleVersion, Errors: []ResourceError{}, Mode: protocol.BundleModeEnforce, Resources: []protocol.BundleAppliedResource{}}
	if b.Mode == bundle.ModeReportOnly {
		rep.Mode = protocol.BundleModeReportOnly
	}
	return rep
}

// apply applies the resources of b that keep selects; with removeStale it removes the managed files that left b.
func (a *Applier) apply(ctx context.Context, b *bundle.Bundle, keep func(bundle.Resource) bool, removeStale bool) Report {
	rep := newReport(b)
	if b.Mode == bundle.ModeReportOnly {
		// Defence in depth: the agent's drift loop skips a report-only bundle, and a caller that does not must still
		// leave the device unchanged (CLAUDE.md agent contract 8).
		return rep
	}
	filesDone := false
	afterFiles := func() {
		if filesDone {
			return
		}
		filesDone = true
		var removed map[string][]string
		if removeStale {
			removed = a.removeStale(b, &rep)
		}
		a.runTriggers(ctx, b, &rep, removed)
	}
	for _, res := range a.sorted(b, keep) {
		if !slices.Contains(order[:slices.Index(order, bundle.TypeFile)+1], res.Type) {
			afterFiles()
		}
		rec, ok := a.reconciler(b, res.Type)
		if !ok {
			rep.fail(res.ID, "unsupported resource type "+res.Type)
			continue
		}
		out := rec.Apply(ctx, res)
		switch out.Status {
		case reconcile.Changed:
			rep.Changed++
			rep.ChangedIDs = append(rep.ChangedIDs, res.ID)
		case reconcile.Error:
			rep.fail(res.ID, out.Message)
			continue
		}
		// The message of an applied resource is a note, e.g. software's superseded package holds.
		rep.Resources = append(rep.Resources, protocol.BundleAppliedResource{ID: res.ID, Status: protocol.ResourceApplied, Message: out.Message})
	}
	afterFiles()
	if !hasLogin(b) && keep(bundle.Resource{ID: reconcile.DenyListID}) && a.login.DenyListManaged() {
		switch written, err := a.login.EnsureDenyList(); {
		case err != nil:
			rep.fail(reconcile.DenyListID, err.Error())
		default:
			if written {
				rep.Changed++
				rep.ChangedIDs = append(rep.ChangedIDs, reconcile.DenyListID)
			}
			// Also when already in place: the server drops status rows that are missing from the next report.
			rep.Resources = append(rep.Resources, protocol.BundleAppliedResource{ID: reconcile.DenyListID, Status: protocol.ResourceApplied})
		}
	}
	return rep
}

// managesHosts reports whether b manages /etc/hosts as a file; the hostname reconciler then leaves it alone (ADR
// 0041 decision 6).
func managesHosts(b *bundle.Bundle) bool {
	return slices.ContainsFunc(b.Resources, func(r bundle.Resource) bool { return r.ID == "file:"+reconcile.HostsFile })
}

// hasLogin reports whether b has a login resource; without one, the applier keeps the deny list of the PAM profile
// in place itself (plan M4a step 0c).
func hasLogin(b *bundle.Bundle) bool {
	return slices.ContainsFunc(b.Resources, func(r bundle.Resource) bool { return r.Type == bundle.TypeLogin })
}

// removeStale deletes files Paddock wrote that left the bundle, unless they were changed locally (plan M2b
// decision 10). A removed unit resource leaves the unit as it is. It returns the removed files with the triggers
// their removal made pending.
func (a *Applier) removeStale(b *bundle.Bundle, rep *Report) map[string][]string {
	removed := map[string][]string{}
	for _, path := range a.stale(b) {
		id := "file:" + path
		triggers := a.file.RemovalTriggers(path)
		if err := a.file.Remove(path); err != nil { // reconcile.ErrModified: left in place and reported
			rep.fail(id, reconcile.Message(err))
			continue
		}
		removed[path] = triggers
		rep.Changed++
		rep.ChangedIDs = append(rep.ChangedIDs, id)
		rep.Resources = append(rep.Resources, protocol.BundleAppliedResource{ID: id, Status: protocol.ResourceApplied})
	}
	return removed
}

// runTriggers runs the pending triggers once each in the order of plan M22 decision 10 and removes each from pending
// when it exits 0. A failed trigger stays pending (plan M22 decision 12); every file resource of b that names it, and
// every file this pass removed whose removal made it pending, reports failed with "trigger_failed: <trigger>".
func (a *Applier) runTriggers(ctx context.Context, b *bundle.Bundle, rep *Report, removed map[string][]string) {
	managed := a.file.Managed
	if len(managed.PendingTriggers) == 0 {
		return
	}
	steps := reconcile.OrderTriggers(managed.PendingTriggers)
	var valid []string
	for _, st := range steps {
		valid = append(valid, st.Covers...)
	}
	// Only a tampered managed.json holds a trigger the policy refuses; it is dropped, never run.
	if err := managed.RemovePending(slices.DeleteFunc(slices.Clone(managed.PendingTriggers), func(t string) bool { return slices.Contains(valid, t) })...); err != nil {
		slog.ErrorContext(ctx, "dropping refused triggers failed", "error", err)
	}
	var files []bundle.Resource
	for _, r := range b.Resources {
		if r.Type == bundle.TypeFile {
			files = append(files, r)
		}
	}
	for _, st := range steps {
		err := reconcile.RunTrigger(ctx, a.sys, st.Trigger)
		if err == nil {
			if err := managed.RemovePending(st.Covers...); err != nil {
				slog.ErrorContext(ctx, "recording a finished trigger failed", "trigger", st.Trigger, "error", err)
			}
			continue
		}
		slog.WarnContext(ctx, "trigger failed; retrying at the next drift pass", "trigger", st.Trigger, "error", err)
		for _, t := range st.Covers {
			msg := "trigger_failed: " + t
			for _, r := range files {
				if slices.Contains(a.file.Triggers(r), t) {
					rep.failTrigger(r.ID, msg)
				}
			}
			for _, path := range slices.Sorted(maps.Keys(removed)) {
				if slices.Contains(removed[path], t) {
					rep.failTrigger("file:"+path, msg)
				}
			}
		}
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

// stale returns the files Paddock wrote that are no longer part of b, sorted.
func (a *Applier) stale(b *bundle.Bundle) []string {
	wanted := map[string]bool{}
	for _, r := range b.Resources {
		if r.Type == bundle.TypeFile {
			var s bundle.FileSpec
			if json.Unmarshal(r.Spec, &s) == nil {
				wanted[s.Path] = true
			}
		}
	}
	var out []string
	for _, path := range a.file.Managed.Paths() {
		if !wanted[path] {
			out = append(out, path)
		}
	}
	return out
}

// Plan plans every resource of b without changing the system.
func (a *Applier) Plan(ctx context.Context, b *bundle.Bundle) []Planned {
	var out []Planned
	for _, res := range a.sorted(b, all) {
		p := Planned{ID: res.ID}
		if rec, ok := a.reconciler(b, res.Type); !ok {
			p.Error = "unsupported resource type " + res.Type
		} else if changes, err := rec.Plan(ctx, res); err != nil {
			p.Error = reconcile.Message(err)
		} else {
			p.Changes = changes
		}
		out = append(out, p)
	}
	if !hasLogin(b) && a.login.DenyListMissing() {
		out = append(out, Planned{ID: reconcile.DenyListID, Changes: []string{"create"}})
	}
	return out
}

// Drifted returns the IDs of planned resources with changes.
func Drifted(plan []Planned) []string {
	var ids []string
	for _, p := range plan {
		if len(p.Changes) > 0 {
			ids = append(ids, p.ID)
		}
	}
	return ids
}

// RejectReason maps a verification error to the reason of bundle.rejected.
func RejectReason(err error) string {
	switch {
	case errors.Is(err, bundle.ErrSignature):
		return "signature"
	case errors.Is(err, bundle.ErrWrongDevice):
		return "wrong_device"
	case errors.Is(err, bundle.ErrDowngrade):
		return "downgrade"
	case errors.Is(err, bundle.ErrSchema):
		return "schema"
	case errors.Is(err, ErrUnknownResourceType):
		return "unknown_resource_type"
	default:
		return strings.ReplaceAll(err.Error(), " ", "_")
	}
}
