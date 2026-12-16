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
	"strings"
	"time"

	"github.com/phischl/paddock-mdm/pkg/bundle"
	"github.com/phischl/paddock-mdm/pkg/protocol"
)

// The WireGuard guard (plan M22 decisions 59–62, ADR 0066 decision 9): when the server is reachable only without
// Paddock's WireGuard connections, the agent takes them down, proves with a probe check-in that they were the cause,
// and lets them connect again later. It acts only on active WireGuard connections that the reconciler's record lists,
// never on Wi-Fi or a connection of anyone else, and it never blocks the device.

// GuardTrigger is the number of failed check-ins in a row, each with a watched connection active, that triggers the
// guard (decision 60).
const GuardTrigger = 3

// GuardProbeBackoff is how long after a failed probe the guard waits at least before it acts again (decision 62).
const GuardProbeBackoff = 60 * time.Minute

// guardHolds are the holds of the first, second and every further round of a series (decision 61).
var guardHolds = []time.Duration{300 * time.Second, 900 * time.Second, 3600 * time.Second}

// guardHold is the hold of round (1-based).
func guardHold(round int) time.Duration {
	return guardHolds[min(round, len(guardHolds))-1]
}

// networkGuard is the guard's part of the record; it survives an agent restart (decision 62).
type networkGuard struct {
	// Series are the open series by profile ID.
	Series map[string]guardSeries `json:"series,omitempty"`
	// ProbeFailedAt is the time of the last failed probe.
	ProbeFailedAt *time.Time `json:"probe_failed_at,omitempty"`
}

type guardSeries struct {
	Round int `json:"round"`
	// Autoconnect is whether the profile's keyfile asked NetworkManager to connect by itself when the series began;
	// only such a profile is held.
	Autoconnect bool `json:"autoconnect,omitempty"`
	// HoldUntil is the end of the current hold; nil when no hold is running.
	HoldUntil *time.Time `json:"hold_until,omitempty"`
	// BundleSHA256 is the SHA-256 of the keyfile the bundle asked for when the series began: a different one ends the
	// series with profile_changed.
	BundleSHA256 string `json:"bundle_sha256"`
}

// guardOpen reports whether a guard series is open for the profile.
func (rec networkRecord) guardOpen(id string) bool {
	_, ok := rec.Guard.Series[id]
	return ok
}

// guardHolding reports whether the profile's keyfile is held with autoconnect=false at now.
func (rec networkRecord) guardHolding(id string, now time.Time) bool {
	s, ok := rec.Guard.Series[id]
	return ok && s.HoldUntil != nil && now.Before(*s.HoldUntil)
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

// GuardCheckin takes the outcome of a regular check-in: reached is whether it got an HTTP response, whatever its
// status (decision 59). A reached check-in ends the series of every connection that is active (connected). After
// GuardTrigger failed check-ins in a row with a watched connection active, and not within GuardProbeBackoff of a
// failed probe, the guard takes the watched connections down and probe reports that the caller must check in at once
// and pass the outcome to GuardProbe (decision 60). Failures are logged; the guard never stops the caller.
func (n *Network) GuardCheckin(ctx context.Context, deviceID string, reached bool) (probe bool) {
	n.guardDown = nil
	rec, found, err := n.loadRecord()
	if !found || err != nil {
		n.guardFailures = 0
		return false
	}
	if reached {
		n.guardFailures = 0
		n.guardConnected(ctx, deviceID, rec)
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
	if p := rec.Guard.ProbeFailedAt; p != nil && n.now().Before(p.Add(GuardProbeBackoff)) {
		return false
	}
	n.guardFailures = 0
	for _, c := range w {
		if out, exit, err := n.Sys.Nmcli(ctx, "connection", "down", "uuid", c.uuid); err != nil || exit != 0 {
			slog.WarnContext(ctx, "network guard: connection down failed", "profile_id", c.profileID, "exit", exit, "output", lastLine(out),
				"error", err)
			continue
		}
		n.guardDown = append(n.guardDown, c)
	}
	slog.InfoContext(ctx, "network guard: server unreachable with Paddock VPN connections up; took them down for a probe",
		"connections", len(n.guardDown))
	return len(n.guardDown) > 0
}

// GuardProbe takes the outcome of the probe check-in that GuardCheckin asked for. Reached: the connections stay down,
// a series starts or goes to its next round for each, and an autoconnect profile is held (decision 61). Not reached:
// the connections are brought up again, nothing is emitted, and the guard waits GuardProbeBackoff (decision 62).
func (n *Network) GuardProbe(ctx context.Context, reached bool) {
	down := n.guardDown
	n.guardDown = nil
	if len(down) == 0 {
		return
	}
	rec, _, err := n.loadRecord()
	if err != nil {
		slog.WarnContext(ctx, "network guard: record unreadable", "error", err)
		return
	}
	saved, _ := json.Marshal(rec)
	now := n.now()
	if !reached {
		for _, c := range down {
			if out, exit, err := n.Sys.Nmcli(ctx, "--wait", "30", "connection", "up", "uuid", c.uuid); err != nil || exit != 0 {
				slog.WarnContext(ctx, "network guard: connection up after the failed probe failed", "profile_id", c.profileID, "exit", exit,
					"output", lastLine(out), "error", err)
			}
		}
		rec.Guard.ProbeFailedAt = &now
		if err := n.saveRecord(rec, &saved); err != nil {
			slog.WarnContext(ctx, "network guard: saving the record failed", "error", err)
		}
		slog.InfoContext(ctx, "network guard: the probe failed too; the connections are up again")
		return
	}
	if rec.Guard.Series == nil {
		rec.Guard.Series = map[string]guardSeries{}
	}
	var holds []watchedConnection
	for _, c := range down {
		data, _, _ := n.Sys.ReadFile(c.keyfile)
		s, open := rec.Guard.Series[c.profileID]
		if !open {
			s = guardSeries{Autoconnect: autoconnects(data), BundleSHA256: rec.Files[c.keyfile].SHA256}
		}
		s.Round++
		s.HoldUntil = nil
		if s.Autoconnect {
			until := now.Add(guardHold(s.Round))
			s.HoldUntil = &until
			holds = append(holds, c)
		}
		rec.Guard.Series[c.profileID] = s
		// The guard took the connection down on purpose; a pending reactivation must not bring it back (decision 99
		// point 6).
		if r, ok := rec.WireGuard[c.profileID]; ok {
			r.ReactivateAttempts, r.ReactivateNotBefore, r.ReactivateLeftDown = 0, nil, false
			rec.WireGuard[c.profileID] = r
		}
		if !open {
			hold := int64(0)
			if s.HoldUntil != nil {
				hold = int64(guardHold(s.Round) / time.Second)
			}
			n.Events.emit(protocol.EventNetworkProfileDisabled, protocol.NetworkProfileDisabled{ProfileID: c.profileID,
				Reason: protocol.NetworkReasonServerUnreachable, HoldSeconds: hold})
		}
	}
	n.setAutoconnect(ctx, &rec, &saved, holds, false)
	slog.InfoContext(ctx, "network guard: the server answered without the VPN connections; they stay down", "connections", len(down))
}

// GuardTick ends the holds that are due: the keyfile is written as the bundle says and reloaded, so that
// NetworkManager connects again by itself (decision 61).
func (n *Network) GuardTick(ctx context.Context) {
	rec, found, err := n.loadRecord()
	if !found || err != nil || len(rec.Guard.Series) == 0 {
		return
	}
	saved, _ := json.Marshal(rec)
	now := n.now()
	var due []watchedConnection
	for _, id := range slices.Sorted(maps.Keys(rec.Guard.Series)) {
		s := rec.Guard.Series[id]
		if s.HoldUntil == nil || now.Before(*s.HoldUntil) {
			continue
		}
		s.HoldUntil = nil
		rec.Guard.Series[id] = s
		for path, f := range rec.Files {
			if f.ProfileID == id && f.Kind == networkKindWireGuard {
				due = append(due, watchedConnection{profileID: id, keyfile: path})
			}
		}
	}
	if len(due) == 0 {
		return
	}
	n.setAutoconnect(ctx, &rec, &saved, due, true)
}

// setAutoconnect rewrites the autoconnect line of the keyfiles of cs and reloads the connections; the record lists the
// new content and the pending reload before a file is written (the order of Apply). A keyfile that does not have the
// line to change is left as it is; the next apply or drift pass writes what the bundle asks for.
func (n *Network) setAutoconnect(ctx context.Context, rec *networkRecord, saved *[]byte, cs []watchedConnection, on bool) {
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
		return
	}
	for _, path := range slices.Sorted(maps.Keys(writes)) {
		if err := n.Sys.WriteFileAtomic(path, writes[path], 0o600, 0, 0); err != nil {
			slog.WarnContext(ctx, "network guard: writing the keyfile failed", "path", path, "error", err)
		}
	}
	if !rec.PendingReload {
		return
	}
	if out, exit, err := n.Sys.Nmcli(ctx, "connection", "reload"); err != nil || exit != 0 {
		slog.WarnContext(ctx, "network guard: nmcli connection reload failed", "exit", exit, "output", lastLine(out), "error", err)
		return
	}
	rec.PendingReload = false
	if err := n.saveRecord(*rec, saved); err != nil {
		slog.WarnContext(ctx, "network guard: saving the record failed", "error", err)
	}
}

// guardConnected ends, with network.profile_enabled{connected}, the series of every connection that is active at a
// reached check-in.
func (n *Network) guardConnected(ctx context.Context, deviceID string, rec networkRecord) {
	if len(rec.Guard.Series) == 0 {
		return
	}
	out, exit, err := n.Sys.Nmcli(ctx, "-t", "-f", "UUID", "connection", "show", "--active")
	if err != nil || exit != 0 {
		slog.WarnContext(ctx, "network guard: reading the active connections failed", "exit", exit, "error", err)
		return
	}
	active := strings.Fields(out)
	saved, _ := json.Marshal(rec)
	for _, id := range slices.Sorted(maps.Keys(rec.Guard.Series)) {
		if slices.Contains(active, connectionUUID(deviceID, id)) {
			n.endSeries(&rec, id, protocol.NetworkReasonConnected)
		}
	}
	if err := n.saveRecord(rec, &saved); err != nil {
		slog.WarnContext(ctx, "network guard: saving the record failed", "error", err)
	}
}

// endSeries closes the series of the profile and emits network.profile_enabled with reason.
func (n *Network) endSeries(rec *networkRecord, id, reason string) {
	delete(rec.Guard.Series, id)
	if len(rec.Guard.Series) == 0 {
		rec.Guard.Series = nil
	}
	n.Events.emit(protocol.EventNetworkProfileEnabled, protocol.NetworkProfileEnabled{ProfileID: id, Reason: reason})
}

// guardApply ends the series of a profile that left the bundle or lost its keyfile (profile_removed) and of one whose
// keyfile the bundle asks for changed (profile_changed); a held profile keeps its series (decision 61). It reports
// whether a series ended, so that the caller renders the files again without that hold.
func (n *Network) guardApply(s networkSpec, rec *networkRecord, w networkWant) bool {
	ended := false
	for _, id := range slices.Sorted(maps.Keys(rec.Guard.Series)) {
		i := slices.IndexFunc(s.Network.WireGuard, func(g bundle.NetworkWireGuard) bool { return g.ID == id })
		if i < 0 || s.Network.WireGuard[i].Address == "" {
			n.endSeries(rec, id, protocol.NetworkReasonProfileRemoved)
			ended = true
			continue
		}
		if w.held[id] {
			continue
		}
		for _, f := range w.files {
			if f.profileID == id && f.kind == networkKindWireGuard && f.data != nil && f.bundleSHA256 != rec.Guard.Series[id].BundleSHA256 {
				n.endSeries(rec, id, protocol.NetworkReasonProfileChanged)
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
