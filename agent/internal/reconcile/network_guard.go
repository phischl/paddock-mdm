package reconcile

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/phischl/paddock-mdm/pkg/bundle"
	"github.com/phischl/paddock-mdm/pkg/protocol"
)

// The WireGuard guard (plan M22 decisions 59–62 as amended by decision 101, ADR 0066 decision 9): when the server is
// reachable only without Paddock's WireGuard connections, the agent takes them down, proves with a probe check-in that
// they were the cause, and brings an autoconnect profile up again when its hold ends. It acts only on WireGuard
// connections that the reconciler's record lists, never on Wi-Fi or a connection of anyone else, the user's own
// connect or disconnect wins, and it never blocks the device.

// GuardTrigger is the number of failed check-ins in a row, each with a watched connection active, that triggers the
// guard (decision 60).
const GuardTrigger = 3

// GuardProbeBackoff is how long after a failed probe the guard waits at least before it acts again (decision 62).
const GuardProbeBackoff = 60 * time.Minute

// guardHolds are the holds of the first, second and every further round of a series (decision 61).
var guardHolds = []time.Duration{300 * time.Second, 900 * time.Second, 3600 * time.Second}

// guardHold is the hold of round (1-based).
func guardHold(round int) time.Duration {
	return guardHolds[min(max(round, 1), len(guardHolds))-1]
}

// Values of guardSeries.PendingEvent (decision 101 point 4).
const (
	pendingDisabled = "disabled"
	pendingEnabled  = "enabled:"
)

// networkGuard is the guard's part of the record; it survives an agent restart (decisions 62 and 101).
type networkGuard struct {
	// Series are the series by profile ID.
	Series map[string]guardSeries `json:"series,omitempty"`
	// ProbeFailedAt is the time of the last failed probe.
	ProbeFailedAt *time.Time `json:"probe_failed_at,omitempty"`
	// ProbeDown are the profiles taken down for a probe whose outcome is not stored yet, sorted, and ProbeDownBoot the
	// boot they were taken down in: after a reboot the list is dropped, so that no connection comes up that the user has
	// not started in this boot.
	ProbeDown     []string `json:"probe_down,omitempty"`
	ProbeDownBoot string   `json:"probe_down_boot,omitempty"`
}

type guardSeries struct {
	Round int `json:"round"`
	// Autoconnect is whether the profile's keyfile asked NetworkManager to connect by itself when the series began;
	// only such a profile is held and brought up when its hold ends.
	Autoconnect bool `json:"autoconnect,omitempty"`
	// HoldUntil is the end of the current hold and HoldStartedAt its start; nil when no hold is running.
	HoldUntil     *time.Time `json:"hold_until,omitempty"`
	HoldStartedAt *time.Time `json:"hold_started_at,omitempty"`
	// UserActivated records that the connection was seen active during the running hold: only the user can have
	// connected it, and the hold's end then brings nothing up.
	UserActivated bool `json:"user_activated,omitempty"`
	// UpDue marks a hold that ended and whose up has not been decided yet.
	UpDue bool `json:"up_due,omitempty"`
	// BundleSHA256 is the SHA-256 of the keyfile the bundle asked for when the series began: a different one ends the
	// series with profile_changed.
	BundleSHA256 string `json:"bundle_sha256"`
	// PendingEvent is the event of a saved change that is not emitted yet ("disabled" or "enabled:<reason>"; a series
	// with an enabled event has ended and is deleted once it is emitted), PendingEventAt the time of that change.
	PendingEvent   string     `json:"pending_event,omitempty"`
	PendingEventAt *time.Time `json:"pending_event_at,omitempty"`
}

// ending reports whether the series has ended and waits only for its event.
func (s guardSeries) ending() bool { return strings.HasPrefix(s.PendingEvent, pendingEnabled) }

// holdRunning reports whether the series holds its keyfile at autoconnect=false at now. A hold never lasts longer than
// its round's length, so a hold end set by a clock that was ahead is due at once (decision 101 point 3).
func (s guardSeries) holdRunning(now time.Time) bool {
	return !s.ending() && s.HoldUntil != nil && now.Before(*s.HoldUntil) && s.HoldUntil.Sub(now) <= guardHold(s.Round)
}

// guardOpen reports whether a guard series is open for the profile.
func (rec networkRecord) guardOpen(id string) bool {
	s, ok := rec.Guard.Series[id]
	return ok && !s.ending()
}

// guardHolding reports whether the profile's keyfile is held with autoconnect=false at now.
func (rec networkRecord) guardHolding(id string, now time.Time) bool {
	s, ok := rec.Guard.Series[id]
	return ok && s.holdRunning(now)
}

// guardSuppresses reports whether the guard keeps the reconciler from bringing the profile's connection up: while its
// hold runs, and for a series of a profile without autoconnect (decision 99 point 6 as narrowed by decision 101
// point 1). An open series whose hold has ended does not suppress it.
func (rec networkRecord) guardSuppresses(id string, now time.Time) bool {
	s, ok := rec.Guard.Series[id]
	return ok && !s.ending() && (s.holdRunning(now) || !s.Autoconnect)
}

// guardKeyfile is the WireGuard keyfile the record lists for the profile, "" without one.
func (rec networkRecord) guardKeyfile(id string) string {
	for _, path := range slices.Sorted(maps.Keys(rec.Files)) {
		if f := rec.Files[path]; f.ProfileID == id && f.Kind == networkKindWireGuard {
			return path
		}
	}
	return ""
}

// watchedConnection is an active Paddock WireGuard connection that the record lists.
type watchedConnection struct {
	profileID string
	uuid      string
	keyfile   string
}

// watched lists the active connections the guard looks at (decision 59): name paddock-<name>, type wireguard, a
// WireGuard keyfile of that name in the record, and the UUID Paddock gave that profile on this device.
func (n *Network) watched(ctx context.Context, deviceID string, rec networkRecord) ([]watchedConnection, error) {
	if !slices.ContainsFunc(slices.Collect(maps.Values(rec.Files)), func(f networkFile) bool { return f.Kind == networkKindWireGuard }) {
		return nil, nil
	}
	out, exit, err := n.Sys.Nmcli(ctx, "-t", "-f", "NAME,UUID,TYPE", "connection", "show", "--active")
	if err != nil || exit != 0 {
		return nil, fmt.Errorf("nmcli active connections: exit %d: %v", exit, err)
	}
	var w []watchedConnection
	for line := range strings.Lines(out) {
		fields := strings.Split(strings.TrimRight(line, "\n"), ":")
		if len(fields) != 3 || fields[2] != "wireguard" {
			continue
		}
		name, ok := strings.CutPrefix(fields[0], "paddock-")
		if !ok {
			continue
		}
		path := keyfilePath(name)
		f, ok := rec.Files[path]
		if !ok || f.Kind != networkKindWireGuard || fields[1] != connectionUUID(deviceID, f.ProfileID) {
			continue
		}
		w = append(w, watchedConnection{profileID: f.ProfileID, uuid: fields[1], keyfile: path})
	}
	return w, nil
}

// BootIDPath holds the kernel's ID of the current boot.
const BootIDPath = "/proc/sys/kernel/random/boot_id"

// bootID is the ID of the current boot, "" when it cannot be read.
func (n *Network) bootID() string {
	data, _, err := n.Sys.ReadFile(BootIDPath)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

// activeUUIDs lists the UUIDs of the active connections.
func (n *Network) activeUUIDs(ctx context.Context) ([]string, error) {
	out, exit, err := n.Sys.Nmcli(ctx, "-t", "-f", "UUID", "connection", "show", "--active")
	if err != nil || exit != 0 {
		return nil, fmt.Errorf("nmcli active connections: exit %d: %v", exit, err)
	}
	return strings.Fields(out), nil
}

// guardState loads the record for a guard entry point and completes the events earlier changes saved but did not
// emit (decision 101 point 4); ok is false without a readable record.
func (n *Network) guardState(ctx context.Context) (rec networkRecord, saved []byte, ok bool) {
	rec, found, err := n.loadRecord()
	if !found || err != nil {
		return rec, nil, false
	}
	saved, _ = json.Marshal(rec)
	n.flushPending(ctx, &rec, &saved)
	return rec, saved, true
}

// GuardCheckin takes the outcome of a regular check-in: reached is whether it got an HTTP response, whatever its
// status (decision 59). A check-in that finds connections taken down for a probe whose outcome is not stored (the agent
// stopped in between) is that probe (decision 101 point 2). A reached check-in ends the series of every connection
// that is active (connected). After GuardTrigger failed check-ins in a row with a watched connection active, and not
// within GuardProbeBackoff of a failed probe, the guard stores the connections it takes down, takes them down, and
// probe reports that the caller must check in at once and pass the outcome to GuardProbe (decision 60). Failures are
// logged; the guard never stops the caller.
func (n *Network) GuardCheckin(ctx context.Context, deviceID string, reached bool) (probe bool) {
	rec, saved, ok := n.guardState(ctx)
	if !ok {
		n.guardFailures = 0
		return false
	}
	n.noteUserActivated(ctx, deviceID, &rec, &saved)
	if len(rec.Guard.ProbeDown) > 0 {
		n.guardFailures = 0
		n.probeOutcome(ctx, deviceID, &rec, &saved, reached)
		return false
	}
	if reached {
		n.guardFailures = 0
		n.guardConnected(ctx, deviceID, &rec, &saved)
		return false
	}
	w, err := n.watched(ctx, deviceID, rec)
	if err != nil {
		slog.WarnContext(ctx, "network guard: reading the active connections failed", "error", err)
		return false
	}
	if len(w) == 0 {
		n.guardFailures = 0
		return false
	}
	n.guardFailures++
	if n.guardFailures < GuardTrigger {
		return false
	}
	now := n.now()
	// A failed probe stored by a clock that was ahead does not delay the next evaluation (decision 101 point 3).
	if p := rec.Guard.ProbeFailedAt; p != nil && !p.After(now) && now.Before(p.Add(GuardProbeBackoff)) {
		return false
	}
	n.guardFailures = 0
	for _, c := range w {
		rec.Guard.ProbeDown = append(rec.Guard.ProbeDown, c.profileID)
	}
	slices.Sort(rec.Guard.ProbeDown)
	rec.Guard.ProbeDownBoot = n.bootID()
	// The list is on disk before the first down, so that a stop before the probe loses no connection.
	if err := n.saveRecord(rec, &saved); err != nil {
		slog.WarnContext(ctx, "network guard: saving the record failed; no connection taken down", "error", err)
		return false
	}
	down := 0
	for _, c := range w {
		if out, exit, err := n.Sys.Nmcli(ctx, "connection", "down", "uuid", c.uuid); err != nil || exit != 0 {
			slog.WarnContext(ctx, "network guard: connection down failed", "profile_id", c.profileID, "exit", exit, "output", lastLine(out),
				"error", err)
			continue
		}
		down++
	}
	slog.InfoContext(ctx, "network guard: server unreachable with Paddock VPN connections up; took them down for a probe",
		"connections", down)
	if down == 0 {
		rec.Guard.ProbeDown, rec.Guard.ProbeDownBoot = nil, ""
		if err := n.saveRecord(rec, &saved); err != nil {
			slog.WarnContext(ctx, "network guard: saving the record failed", "error", err)
		}
		return false
	}
	return true
}

// GuardProbe takes the outcome of the probe check-in that GuardCheckin asked for.
func (n *Network) GuardProbe(ctx context.Context, deviceID string, reached bool) {
	rec, saved, ok := n.guardState(ctx)
	if !ok || len(rec.Guard.ProbeDown) == 0 {
		return
	}
	n.probeOutcome(ctx, deviceID, &rec, &saved, reached)
}

// probeOutcome resolves rec.Guard.ProbeDown with the probe's outcome; a listed profile that left the record or whose
// connection is active again is dropped without a call. Reached: the connections stay down, a series starts or goes
// to its next round for each, and an autoconnect profile is held (decision 61). Not reached: the connections are
// brought up again, nothing is emitted, and the guard waits GuardProbeBackoff (decision 62). The list is cleared in
// the save that stores the outcome.
func (n *Network) probeOutcome(ctx context.Context, deviceID string, rec *networkRecord, saved *[]byte, reached bool) {
	active, err := n.activeUUIDs(ctx)
	if err != nil {
		slog.WarnContext(ctx, "network guard: reading the active connections failed", "error", err)
	}
	var down []watchedConnection
	listed := rec.Guard.ProbeDown
	if boot := n.bootID(); boot != rec.Guard.ProbeDownBoot {
		slog.InfoContext(ctx, "network guard: the connections taken down for a probe belong to another boot; dropped")
		listed = nil
	}
	for _, id := range listed {
		path := rec.guardKeyfile(id)
		u := connectionUUID(deviceID, id)
		if path == "" || slices.Contains(active, u) {
			continue
		}
		down = append(down, watchedConnection{profileID: id, uuid: u, keyfile: path})
	}
	rec.Guard.ProbeDown, rec.Guard.ProbeDownBoot = nil, ""
	now := n.now()
	if len(down) == 0 {
		if err := n.saveRecord(*rec, saved); err != nil {
			slog.WarnContext(ctx, "network guard: saving the record failed", "error", err)
		}
		return
	}
	if !reached {
		// Up before the save: a stop in between leaves the list on disk, and the connections it finds active again
		// are dropped from it.
		for _, c := range down {
			if out, exit, err := n.Sys.Nmcli(ctx, "--wait", "30", "connection", "up", "uuid", c.uuid); err != nil || exit != 0 {
				slog.WarnContext(ctx, "network guard: connection up after the failed probe failed", "profile_id", c.profileID, "exit", exit,
					"output", lastLine(out), "error", err)
			}
		}
		rec.Guard.ProbeFailedAt = &now
		if err := n.saveRecord(*rec, saved); err != nil {
			slog.WarnContext(ctx, "network guard: saving the record failed", "error", err)
		}
		slog.InfoContext(ctx, "network guard: the probe failed too; the connections are up again", "connections", len(down))
		return
	}
	if rec.Guard.Series == nil {
		rec.Guard.Series = map[string]guardSeries{}
	}
	var holds []watchedConnection
	for _, c := range down {
		s, open := rec.Guard.Series[c.profileID]
		if !open || s.ending() {
			data, _, _ := n.Sys.ReadFile(c.keyfile)
			s = guardSeries{Autoconnect: autoconnects(data), BundleSHA256: rec.Files[c.keyfile].SHA256, PendingEvent: pendingDisabled,
				PendingEventAt: &now}
		}
		s.Round++
		s.HoldUntil, s.HoldStartedAt, s.UserActivated, s.UpDue = nil, nil, false, false
		if s.Autoconnect {
			until := now.Add(guardHold(s.Round))
			s.HoldUntil, s.HoldStartedAt = &until, &now
			holds = append(holds, c)
		}
		rec.Guard.Series[c.profileID] = s
		// The guard took the connection down on purpose; a pending reactivation must not bring it back (decision 99
		// point 6).
		if r, ok := rec.WireGuard[c.profileID]; ok {
			rec.WireGuard[c.profileID] = clearReactivation(r)
		}
	}
	if stored, _ := n.setAutoconnect(ctx, rec, saved, holds, false); !stored {
		return
	}
	n.flushPending(ctx, rec, saved)
	slog.InfoContext(ctx, "network guard: the server answered without the VPN connections; they stay down", "connections", len(down))
}

// GuardTick completes pending events, notes a user's connect during a running hold, and ends the holds that are due:
// the keyfile is written as the bundle says and reloaded, and the connection of an autoconnect profile the guard took
// down is brought up unless the user connected it during the hold (decision 101 point 1). The save that ends a hold
// marks the up as due (up_due), so that a failed reload or read, or a stop before the up, repeats it at a later tick.
func (n *Network) GuardTick(ctx context.Context, deviceID string) {
	rec, saved, ok := n.guardState(ctx)
	if !ok || len(rec.Guard.Series) == 0 {
		return
	}
	n.noteUserActivated(ctx, deviceID, &rec, &saved)
	now := n.now()
	var cs []watchedConnection
	for _, id := range slices.Sorted(maps.Keys(rec.Guard.Series)) {
		s := rec.Guard.Series[id]
		if s.ending() || s.HoldUntil == nil || s.holdRunning(now) {
			continue
		}
		s.HoldUntil, s.UpDue = nil, s.Autoconnect
		rec.Guard.Series[id] = s
		if path := rec.guardKeyfile(id); path != "" {
			cs = append(cs, watchedConnection{profileID: id, uuid: connectionUUID(deviceID, id), keyfile: path})
		}
	}
	if len(cs) > 0 {
		if stored, _ := n.setAutoconnect(ctx, &rec, &saved, cs, true); !stored {
			return
		}
	}
	n.upDue(ctx, deviceID, &rec, &saved, now)
}

// upDue brings up the connections whose hold ended (up_due), after a reload that is still pending; it stops, keeping
// the mark, when the reload or the read of the active connections fails. The mark is cleared after a successful up,
// when the user connected the connection during the hold or it is active, or when a failed up hands the retries to
// decision 99 point 5.
func (n *Network) upDue(ctx context.Context, deviceID string, rec *networkRecord, saved *[]byte, now time.Time) {
	var due []string
	for _, id := range slices.Sorted(maps.Keys(rec.Guard.Series)) {
		if s := rec.Guard.Series[id]; s.UpDue && !s.ending() {
			due = append(due, id)
		}
	}
	if len(due) == 0 {
		return
	}
	if rec.PendingReload {
		if out, exit, err := n.Sys.Nmcli(ctx, "connection", "reload"); err != nil || exit != 0 {
			slog.WarnContext(ctx, "network guard: nmcli connection reload failed; the up waits", "exit", exit, "output", lastLine(out), "error", err)
			return
		}
		rec.PendingReload = false
	}
	active, err := n.activeUUIDs(ctx)
	if err != nil {
		slog.WarnContext(ctx, "network guard: reading the active connections failed; the up waits", "error", err)
		if err := n.saveRecord(*rec, saved); err != nil {
			slog.WarnContext(ctx, "network guard: saving the record failed", "error", err)
		}
		return
	}
	for _, id := range due {
		s := rec.Guard.Series[id]
		u := connectionUUID(deviceID, id)
		s.UpDue = false
		rec.Guard.Series[id] = s
		if rec.guardKeyfile(id) == "" || s.UserActivated || slices.Contains(active, u) || n.activatedSince(ctx, u, s.HoldStartedAt, now) {
			continue
		}
		if out, exit, err := n.Sys.Nmcli(ctx, "--wait", "30", "connection", "up", "uuid", u); err != nil || exit != 0 {
			slog.WarnContext(ctx, "network guard: connection up at the end of the hold failed; retried", "profile_id", id,
				"exit", exit, "output", lastLine(out), "error", err)
			// The retries of decision 99 point 5 take over: the agent's own failed up left the connection down.
			r := rec.WireGuard[id]
			next := now.Add(reactivateBackoff[0])
			r.ReactivateAttempts, r.ReactivateNotBefore, r.ReactivateLeftDown = 1, &next, true
			rec.WireGuard[id] = r
		}
	}
	if err := n.saveRecord(*rec, saved); err != nil {
		slog.WarnContext(ctx, "network guard: saving the record failed", "error", err)
	}
}

// activatedSince reports whether NetworkManager activated the connection after the hold started, or at a time after
// now (a clock step): the user then connected it during the hold. A value that cannot be read is logged and decides
// nothing.
func (n *Network) activatedSince(ctx context.Context, uuid string, start *time.Time, now time.Time) bool {
	out, exit, err := n.Sys.Nmcli(ctx, "-g", "connection.timestamp", "connection", "show", "uuid", uuid)
	v, perr := strconv.ParseInt(strings.TrimSpace(out), 10, 64)
	if err != nil || exit != 0 || perr != nil || v <= 0 {
		slog.WarnContext(ctx, "network guard: the connection's activation time is unreadable", "uuid", uuid, "exit", exit, "error", err)
		return false
	}
	at := time.Unix(v, 0)
	return at.After(now) || (start != nil && at.After(start.Truncate(time.Second)))
}

// noteUserActivated sets user_activated on every series with a running hold, or whose hold ended and whose up is still
// due, when its connection is active: the agent runs no up for it in that time, so only the user can have connected it.
func (n *Network) noteUserActivated(ctx context.Context, deviceID string, rec *networkRecord, saved *[]byte) {
	now := n.now()
	watch := func(s guardSeries) bool { return (s.holdRunning(now) || (s.UpDue && !s.ending())) && !s.UserActivated }
	running := false
	for _, s := range rec.Guard.Series {
		running = running || watch(s)
	}
	if !running {
		return
	}
	active, err := n.activeUUIDs(ctx)
	if err != nil {
		slog.WarnContext(ctx, "network guard: reading the active connections failed", "error", err)
		return
	}
	for _, id := range slices.Sorted(maps.Keys(rec.Guard.Series)) {
		if s := rec.Guard.Series[id]; watch(s) && slices.Contains(active, connectionUUID(deviceID, id)) {
			s.UserActivated = true
			rec.Guard.Series[id] = s
		}
	}
	if err := n.saveRecord(*rec, saved); err != nil {
		slog.WarnContext(ctx, "network guard: saving the record failed", "error", err)
	}
}

// setAutoconnect rewrites the autoconnect line of the keyfiles of cs and reloads the connections; the record (with
// every series change the caller made) lists the new content and the pending reload before a file is written. saved
// is false when the record could not be saved: then nothing was written. A keyfile that does not have the line to
// change is left as it is; the next apply or drift pass writes what the bundle asks for.
func (n *Network) setAutoconnect(ctx context.Context, rec *networkRecord, saved *[]byte, cs []watchedConnection, on bool) (ok, reloaded bool) {
	from, to := "\nautoconnect=true\n", "\nautoconnect=false\n"
	if on {
		from, to = to, from
	}
	writes := map[string][]byte{}
	for _, c := range cs {
		data, _, err := n.Sys.ReadFile(c.keyfile)
		if err != nil || !bytes.Contains(data, []byte(from)) {
			continue
		}
		data = bytes.Replace(data, []byte(from), []byte(to), 1)
		sum := sha256.Sum256(data)
		f := rec.Files[c.keyfile]
		f.SHA256 = hex.EncodeToString(sum[:])
		rec.Files[c.keyfile] = f
		writes[c.keyfile] = data
		rec.PendingReload = true
	}
	if err := n.saveRecord(*rec, saved); err != nil {
		slog.WarnContext(ctx, "network guard: saving the record failed", "error", err)
		return false, false
	}
	for _, path := range slices.Sorted(maps.Keys(writes)) {
		if err := n.Sys.WriteFileAtomic(path, writes[path], 0o600, 0, 0); err != nil {
			slog.WarnContext(ctx, "network guard: writing the keyfile failed", "path", path, "error", err)
		}
	}
	if !rec.PendingReload {
		return true, true
	}
	if out, exit, err := n.Sys.Nmcli(ctx, "connection", "reload"); err != nil || exit != 0 {
		slog.WarnContext(ctx, "network guard: nmcli connection reload failed", "exit", exit, "output", lastLine(out), "error", err)
		return true, false
	}
	rec.PendingReload = false
	if err := n.saveRecord(*rec, saved); err != nil {
		slog.WarnContext(ctx, "network guard: saving the record failed", "error", err)
	}
	return true, true
}

// guardConnected ends, with network.profile_enabled{connected}, the series of every connection that is active at a
// reached check-in.
func (n *Network) guardConnected(ctx context.Context, deviceID string, rec *networkRecord, saved *[]byte) {
	if !slices.ContainsFunc(slices.Collect(maps.Values(rec.Guard.Series)), func(s guardSeries) bool { return !s.ending() }) {
		return
	}
	active, err := n.activeUUIDs(ctx)
	if err != nil {
		slog.WarnContext(ctx, "network guard: reading the active connections failed", "error", err)
		return
	}
	now := n.now()
	for _, id := range slices.Sorted(maps.Keys(rec.Guard.Series)) {
		if rec.guardOpen(id) && slices.Contains(active, connectionUUID(deviceID, id)) {
			endSeries(rec, id, protocol.NetworkReasonConnected, now)
		}
	}
	if err := n.saveRecord(*rec, saved); err != nil {
		slog.WarnContext(ctx, "network guard: saving the record failed", "error", err)
		return
	}
	n.flushPending(ctx, rec, saved)
}

// endSeries marks the series of the profile as ended with reason; flushPending emits network.profile_enabled once the
// record is saved and then deletes the series.
func endSeries(rec *networkRecord, id, reason string, now time.Time) {
	s := rec.Guard.Series[id]
	s.PendingEvent, s.PendingEventAt = pendingEnabled+reason, &now
	s.HoldUntil, s.HoldStartedAt, s.UpDue = nil, nil, false
	rec.Guard.Series[id] = s
}

// flushPending emits the events of saved series changes with the time of their change, then clears them (an ended
// series is deleted) and saves. The caller has saved rec. A stop between the event and the save repeats one event.
func (n *Network) flushPending(ctx context.Context, rec *networkRecord, saved *[]byte) {
	emitted := false
	for _, id := range slices.Sorted(maps.Keys(rec.Guard.Series)) {
		s := rec.Guard.Series[id]
		if s.PendingEvent == "" {
			continue
		}
		at := n.now()
		if s.PendingEventAt != nil {
			at = *s.PendingEventAt
		}
		if reason, ok := strings.CutPrefix(s.PendingEvent, pendingEnabled); ok {
			n.Events.emitAt(protocol.EventNetworkProfileEnabled, at, protocol.NetworkProfileEnabled{ProfileID: id, Reason: reason})
			delete(rec.Guard.Series, id)
		} else {
			hold := int64(0)
			if s.Autoconnect {
				hold = int64(guardHold(1) / time.Second)
			}
			n.Events.emitAt(protocol.EventNetworkProfileDisabled, at, protocol.NetworkProfileDisabled{ProfileID: id,
				Reason: protocol.NetworkReasonServerUnreachable, HoldSeconds: hold})
			s.PendingEvent, s.PendingEventAt = "", nil
			rec.Guard.Series[id] = s
		}
		emitted = true
	}
	if !emitted {
		return
	}
	if len(rec.Guard.Series) == 0 {
		rec.Guard.Series = nil
	}
	if err := n.saveRecord(*rec, saved); err != nil {
		slog.WarnContext(ctx, "network guard: saving the record failed", "error", err)
	}
}

// guardApply ends the series of a profile that left the bundle or lost its keyfile (profile_removed) and of one whose
// keyfile the bundle asks for changed (profile_changed); a held profile keeps its series (decision 61). It reports
// whether a series ended, so that the caller renders the files again without that hold. The events follow the
// caller's save (flushPending).
func (n *Network) guardApply(s networkSpec, rec *networkRecord, w networkWant) bool {
	ended := false
	now := n.now()
	for _, id := range slices.Sorted(maps.Keys(rec.Guard.Series)) {
		if !rec.guardOpen(id) {
			continue
		}
		i := slices.IndexFunc(s.Network.WireGuard, func(g bundle.NetworkWireGuard) bool { return g.ID == id })
		if i < 0 || s.Network.WireGuard[i].Address == "" {
			endSeries(rec, id, protocol.NetworkReasonProfileRemoved, now)
			ended = true
			continue
		}
		if w.held[id] {
			continue
		}
		for _, f := range w.files {
			if f.profileID == id && f.kind == networkKindWireGuard && f.data != nil && f.bundleSHA256 != rec.Guard.Series[id].BundleSHA256 {
				endSeries(rec, id, protocol.NetworkReasonProfileChanged, now)
				ended = true
			}
		}
	}
	return ended
}

// autoconnects reports whether a keyfile asks NetworkManager to connect by itself.
func autoconnects(keyfile []byte) bool {
	return bytes.Contains(keyfile, []byte("\nautoconnect=true\n"))
}
