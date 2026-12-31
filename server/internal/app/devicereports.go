package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/pkg/escrow"
	"github.com/phischl/paddock-mdm/pkg/protocol"
	"github.com/phischl/paddock-mdm/pkg/secretbox"
	"github.com/phischl/paddock-mdm/server/internal/adapters/postgres/pgstore"
	"github.com/phischl/paddock-mdm/server/internal/domain/audit"
	"github.com/phischl/paddock-mdm/server/internal/domain/components"
	"github.com/phischl/paddock-mdm/server/internal/domain/device"
	"github.com/phischl/paddock-mdm/server/internal/domain/statechange"
	"github.com/phischl/paddock-mdm/server/internal/ingest"
	"github.com/phischl/paddock-mdm/server/internal/inventory"
	"github.com/phischl/paddock-mdm/server/internal/platform/db"
	"github.com/phischl/paddock-mdm/server/internal/problem"
)

// DeviceReports turn heartbeats and events from devices into status, quarantine and audit events (worker, plan
// M2a decisions 12 and 14). The caller's context carries a system principal of the device's organization.
type DeviceReports struct {
	runner *ActionRunner
	org    *db.OrgPool
	peers  *NetworkPeers
	now    func() time.Time
	// afterClockRead runs in the clock drift claim after it read the clock state and before it updates the episode
	// (tests of the race with a concurrent check-in, PDK-418).
	afterClockRead func(ctx context.Context) error
}

// NewDeviceReports creates the use cases.
func NewDeviceReports(runner *ActionRunner, org *db.OrgPool) *DeviceReports {
	return &DeviceReports{runner: runner, org: org, peers: NewNetworkPeers(runner, org), now: time.Now}
}

// RecordFleetReport records the device token and the announced enrollment reset a heartbeat carries for the active
// device of the organization in ctx (ADR 0057); an older report never overwrites a newer one. A token received
// inventory.TokenMaxAge or longer ago, such as one of a heartbeat that waited in the queue, is not recorded: it is no
// longer decided.
func (d *DeviceReports) RecordFleetReport(ctx context.Context, hb ingest.Heartbeat) error {
	token := hb.FleetDeviceToken
	if d.now().Sub(hb.ReceivedAt) >= inventory.TokenMaxAge {
		token = ""
	}
	if token == "" && hb.FleetEnrollmentResetAt == nil {
		return nil
	}
	return d.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		if token != "" {
			if err := q.RecordFleetDeviceToken(ctx, pgstore.RecordFleetDeviceTokenParams{Token: token,
				ReportedAt: hb.ReceivedAt, DeviceID: hb.DeviceID}); err != nil {
				return err
			}
		}
		if hb.FleetEnrollmentResetAt == nil {
			return nil
		}
		return q.RecordFleetEnrollmentReset(ctx, pgstore.RecordFleetEnrollmentResetParams{ResetAt: *hb.FleetEnrollmentResetAt,
			DeviceID: hb.DeviceID})
	})
}

// RecordSecretsKey stores the encryption key a heartbeat carries for a device of the organization in ctx that is not
// retired or rejected (plan M22 decision 17). Every stored key queues a recompile, so that the device's secrets are
// sealed to it; the first key is stored without an audit event, a key that replaces a different stored key records
// device.secrets_key_changed with the fingerprints of both. A heartbeat received before the stored key's, one of a
// suspected clone and a key that is not secretbox.KeySize bytes change nothing; the last is logged without its value.
// A quarantined device stores its key too: the agent reports it only until a check-in succeeded, which the gateway
// already answered.
func (d *DeviceReports) RecordSecretsKey(ctx context.Context, hb ingest.Heartbeat) error {
	key := hb.SecretsPublicKey
	if len(key) == 0 || hb.CloneSuspected {
		return nil
	}
	if len(key) != secretbox.KeySize {
		slog.WarnContext(ctx, "ignoring a device encryption key of the wrong size", "device_id", hb.DeviceID, "length", len(key))
		return nil
	}
	spec := ActionSpec{Code: audit.CodeDeviceSecretsKeyChanged, Target: &audit.Target{Type: "device", ID: hb.DeviceID.String()}}
	_, err := d.runner.RecordOnceOrChange(ctx, spec, func(ctx context.Context, q *pgstore.Queries, rec Recorder) (bool, error) {
		dev, err := q.LockDevice(ctx, hb.DeviceID)
		if err != nil {
			return false, notFound(err)
		}
		if dev.State == device.StateRetired || dev.State == device.StateRejected || bytes.Equal(dev.SecretsPublicKey, key) ||
			dev.SecretsKeyUpdatedAt != nil && !dev.SecretsKeyUpdatedAt.Before(hb.ReceivedAt) {
			return false, nil
		}
		if _, err := q.StoreDeviceSecretsKey(ctx, pgstore.StoreDeviceSecretsKeyParams{SecretsPublicKey: key,
			ReceivedAt: hb.ReceivedAt, DeviceID: hb.DeviceID}); err != nil {
			return false, err
		}
		rec.StateChanged(statechange.ScopeDevice, hb.DeviceID)
		if dev.SecretsPublicKey == nil {
			return false, nil
		}
		rec.SetParam("old_fingerprint", secretsKeyFingerprint(dev.SecretsPublicKey))
		rec.SetParam("new_fingerprint", secretsKeyFingerprint(key))
		return true, nil
	})
	return err
}

// secretsKeyFingerprint is the first 8 hex characters of the SHA-256 of a public key: enough to tell keys apart in the
// audit trail, and the only key material it holds (plan M22 decision 17).
func secretsKeyFingerprint(key []byte) string {
	sum := sha256.Sum256(key)
	return hex.EncodeToString(sum[:4])
}

// RecordStatus materializes a heartbeat into device_status; an older heartbeat never overwrites a newer one. A heartbeat
// that shows a restarted event counter is recorded first (plan M8b decision 22); afterwards the clock drift of the
// device is evaluated (decision 14).
func (d *DeviceReports) RecordStatus(ctx context.Context, hb ingest.Heartbeat) error {
	if err := d.detectEventSeqReset(ctx, hb); err != nil {
		return err
	}
	health := hb.Health
	if len(health) == 0 {
		health = json.RawMessage(`{}`)
	}
	at := hb.ReceivedAt
	var raise, clear bool
	err := d.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		versions := make([]int32, 0, len(hb.SchemaVersions))
		for _, v := range hb.SchemaVersions {
			versions = append(versions, int32(v)) //nolint:gosec // the gateway bounds versions to 1–1000
		}
		outdated := []string{}
		if installed := HealthComponents(health); installed != nil {
			targets, err := ComponentTargets(ctx, q)
			if err != nil {
				return err
			}
			outdated = components.Outdated(installed, targets)
		}
		reboot := healthReboot(health)
		if err := q.UpsertDeviceStatus(ctx, pgstore.UpsertDeviceStatusParams{
			DeviceID: hb.DeviceID, OrganizationID: hb.OrganizationID, LastContactAt: &at,
			AppliedBundleVersion: &hb.AppliedBundleVersion, AgentVersion: &hb.AgentVersion, LastSeq: hb.Seq, Health: health,
			SchemaVersions: versions, Arch: hb.Arch, ComponentsOutdated: outdated,
			ClockOffsetS: &hb.ClockOffsetS, EventSeqHigh: hb.EventSeqHigh,
			RebootRequired: reboot.required, RebootPendingSince: reboot.pendingSince, RebootDueAt: reboot.dueAt,
			RebootDeferralsUsed: reboot.deferralsUsed,
		}); err != nil {
			return err
		}
		if hostname, ok := ReportedHostname(health); ok {
			if _, err := q.UpdateReportedHostname(ctx, pgstore.UpdateReportedHostnameParams{ID: hb.DeviceID, Hostname: hostname}); err != nil {
				return err
			}
		}
		if root, ok := RootVolume(diskHealth(health)); ok {
			if _, err := q.SetRootHeaderVolume(ctx, pgstore.SetRootHeaderVolumeParams{Volume: root, DeviceID: hb.DeviceID}); err != nil {
				return err
			}
		}
		clock, err := q.GetDeviceClockState(ctx, hb.DeviceID)
		if err != nil {
			return err
		}
		raise, clear = clockTransition(clock)
		return recordSoftwareStatus(ctx, q, hb, health, clock.LastContactAt)
	})
	if err != nil {
		return err
	}
	if err := d.recordOSRelease(ctx, hb); err != nil {
		return err
	}
	if !raise && !clear {
		return nil
	}
	return d.recordClockDrift(ctx, hb.DeviceID, raise)
}

// RecordWireGuardKeys weighs the WireGuard keys a heartbeat reports (health.network.wireguard) with
// NetworkPeers.RecordKeys (plan M22 decision 50); those of a suspected clone's heartbeat are not weighed. It runs for
// every heartbeat, coalesced or not (PDK-1459): the agent reports a changed key once and resends it only after 24 hours.
// A key the device's row already holds at the same epoch changes nothing (rule 4).
func (d *DeviceReports) RecordWireGuardKeys(ctx context.Context, hb ingest.Heartbeat) error {
	if hb.CloneSuspected {
		return nil
	}
	keys := healthWireGuardKeys(hb.Health)
	if len(keys) == 0 {
		return nil
	}
	return d.peers.RecordKeys(ctx, hb.DeviceID, keys)
}

// healthWireGuardKeys reads health.network.wireguard of a check-in; an unreadable report reads as none.
func healthWireGuardKeys(health json.RawMessage) []protocol.WireGuardKey {
	var h struct {
		Network *protocol.NetworkHealth `json:"network"`
	}
	if json.Unmarshal(health, &h) != nil || h.Network == nil {
		return nil
	}
	return h.Network.WireGuard
}

// reportedReboot is the restart a check-in reports (plan M20 decision 18): required is reboot_required; the other
// fields are the agent's reboot object, nil while it sends none (an agent without health.reboot).
type reportedReboot struct {
	required      bool
	pendingSince  *time.Time
	dueAt         *time.Time
	deferralsUsed *int32
}

// healthReboot reads the restart state of a health report; an unreadable report reads as nothing pending. A reboot
// object that cannot be read is ignored: the device still reports reboot_required, and a restart that was pending
// stays pending (fail safe).
func healthReboot(health json.RawMessage) reportedReboot {
	var h struct {
		RebootRequired bool            `json:"reboot_required"`
		Reboot         json.RawMessage `json:"reboot"`
	}
	if json.Unmarshal(health, &h) != nil || !h.RebootRequired {
		return reportedReboot{}
	}
	out := reportedReboot{required: true}
	var status protocol.RebootStatus
	if len(h.Reboot) == 0 || json.Unmarshal(h.Reboot, &status) != nil {
		return out
	}
	if !status.PendingSince.IsZero() {
		out.pendingSince = &status.PendingSince
	}
	out.dueAt = status.DueAt
	n := int32(min(max(status.DeferralsUsed, 0), 1000)) //nolint:gosec // bounded above
	out.deferralsUsed = &n
	return out
}

// recordOSRelease follows the device's os-release (ID, VERSION_ID) as its check-in reports it and records
// device.os_release_changed once per change (PDK-695). Only an active device follows, and only a heartbeat that is
// not older than the newest materialized one: a retried older heartbeat or a clone on another release would write
// the old release back. The cheap unlocked read comes first; the claim repeats it under the lock of the device row, so
// a redelivered or concurrent heartbeat finds the stored value current and records nothing. A check-in without the
// field changes nothing.
func (d *DeviceReports) recordOSRelease(ctx context.Context, hb ingest.Heartbeat) error {
	id, versionID, ok := device.ReportedOSRelease(hb.OSRelease)
	if !ok {
		return nil
	}
	var due bool
	if err := d.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		dev, err := q.GetDevice(ctx, hb.DeviceID)
		if err != nil {
			return notFound(err)
		}
		due, err = osReleaseDue(ctx, q, dev, hb, id, versionID)
		return err
	}); err != nil || !due {
		return err
	}
	spec := ActionSpec{Code: audit.CodeDeviceOSReleaseChanged, Target: &audit.Target{Type: "device", ID: hb.DeviceID.String()}}
	_, err := d.runner.RecordOnceWith(ctx, spec, func(ctx context.Context, q *pgstore.Queries, rec Recorder) (bool, error) {
		dev, err := q.LockDevice(ctx, hb.DeviceID)
		if err != nil {
			return false, notFound(err)
		}
		if due, err := osReleaseDue(ctx, q, dev, hb, id, versionID); err != nil || !due {
			return false, err
		}
		var stored map[string]string
		_ = json.Unmarshal(dev.OsRelease, &stored) // null or a malformed value reads as unknown
		if _, err := q.UpdateDeviceOSRelease(ctx, pgstore.UpdateDeviceOSReleaseParams{DeviceID: hb.DeviceID, OsID: id, VersionID: versionID}); err != nil {
			return false, err
		}
		rec.SetParam("old_id", device.StoredOSReleaseValue(stored["id"]))
		rec.SetParam("old_version_id", device.StoredOSReleaseValue(stored["version_id"]))
		rec.SetParam("new_id", id)
		rec.SetParam("new_version_id", versionID)
		rec.StateChanged(statechange.ScopeDevice, hb.DeviceID)
		return true, nil
	})
	return err
}

// osReleaseDue reports whether the heartbeat's os-release is to replace the stored one.
func osReleaseDue(ctx context.Context, q *pgstore.Queries, dev pgstore.Device, hb ingest.Heartbeat, id, versionID string) (bool, error) {
	if dev.State != device.StateActive {
		return false, nil
	}
	var stored map[string]string
	_ = json.Unmarshal(dev.OsRelease, &stored)
	if stored["id"] == id && stored["version_id"] == versionID {
		return false, nil
	}
	clock, err := q.GetDeviceClockState(ctx, hb.DeviceID)
	if err != nil {
		return false, notFound(err)
	}
	return clock.LastContactAt == nil || !clock.LastContactAt.After(hb.ReceivedAt), nil
}

// detectEventSeqReset records device.event_seq_reset when the heartbeat claims a highest event number below one the
// gateway received before it (plan M8b decision 22, amendment 2026-10-24). Events received after the heartbeat are no
// evidence: the agent sends the events it numbered after a check-in right after it, and the worker may record them
// first. The contiguous pointer is not compared: every number up to it was delivered or lies below a delivered
// agent.events_dropped event, so the bounded maximum covers it without counting events received later.
func (d *DeviceReports) detectEventSeqReset(ctx context.Context, hb ingest.Heartbeat) error {
	var before int64
	err := d.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		var err error
		before, err = q.MaxDeviceEventSeenBefore(ctx, pgstore.MaxDeviceEventSeenBeforeParams{DeviceID: hb.DeviceID, Before: hb.ReceivedAt})
		return err
	})
	if err != nil || hb.EventSeqHigh >= before {
		return err
	}
	return d.recordEventSeqReset(ctx, hb)
}

// recordEventSeqReset forgets the event numbers the device delivered before the heartbeat, its dropped ranges, its
// open gaps (closed without an event) and the order of its software requests and withdrawals (plan M19 D8.5: the old
// numbers cannot be compared with the new ones), recorded once under the lock of the device's status row: the claim re-reads the delivered numbers in the event's
// transaction, so a second delivery of the same heartbeat finds nothing left to forget and records nothing.
func (d *DeviceReports) recordEventSeqReset(ctx context.Context, hb ingest.Heartbeat) error {
	spec := ActionSpec{Code: audit.CodeDeviceEventSeqReset, Target: &audit.Target{Type: "device", ID: hb.DeviceID.String()}}
	_, err := d.runner.RecordOnceWith(ctx, spec, func(ctx context.Context, q *pgstore.Queries, rec Recorder) (bool, error) {
		// Taken first, as an event batch does, so the reset and a batch with a request or withdrawal of the device wait
		// for each other in one order.
		if err := q.LockSoftwareRequestOrder(ctx, hb.DeviceID); err != nil {
			return false, err
		}
		// The event gap round takes the same lock (EventGaps.evaluate); a device that never checked in has no row.
		if _, err := q.LockDeviceEventSeq(ctx, hb.DeviceID); err != nil && !db.IsNoRows(err) {
			return false, err
		}
		previous, err := q.MaxDeviceEventSeenBefore(ctx, pgstore.MaxDeviceEventSeenBeforeParams{DeviceID: hb.DeviceID, Before: hb.ReceivedAt})
		if err != nil || hb.EventSeqHigh >= previous {
			return false, err
		}
		forgotten, err := q.DeleteDeviceEventSeenBefore(ctx, pgstore.DeleteDeviceEventSeenBeforeParams{DeviceID: hb.DeviceID, Before: hb.ReceivedAt})
		if err != nil || forgotten == 0 {
			return false, err
		}
		if err := q.DeleteDeviceEventDropped(ctx, hb.DeviceID); err != nil {
			return false, err
		}
		now := d.now()
		if err := q.CloseOpenDeviceEventGaps(ctx, pgstore.CloseOpenDeviceEventGapsParams{Now: &now, DeviceID: hb.DeviceID}); err != nil {
			return false, err
		}
		if err := q.ResetEventSeq(ctx, pgstore.ResetEventSeqParams{High: hb.EventSeqHigh, DeviceID: hb.DeviceID}); err != nil {
			return false, err
		}
		if err := q.DeleteSoftwareRequestWithdrawals(ctx, hb.DeviceID); err != nil {
			return false, err
		}
		if err := q.UnorderSoftwareRequests(ctx, hb.DeviceID); err != nil {
			return false, err
		}
		rec.SetParam("previous_high", previous)
		rec.SetParam("reported_high", hb.EventSeqHigh)
		rec.SetParam("events_seen", forgotten)
		return true, nil
	})
	return err
}

// clockTransition evaluates the stored clock state, which reflects the newest materialized check-in: a heartbeat that
// arrived out of order did not overwrite it and so changes nothing.
func clockTransition(clock pgstore.GetDeviceClockStateRow) (raise, clear bool) {
	if clock.ClockOffsetS == nil {
		return false, false
	}
	return device.DriftState(time.Duration(*clock.ClockOffsetS)*time.Second, clock.ClockDriftSince != nil)
}

// recordClockDrift opens (device.clock_drift) or closes (device.clock_drift_cleared) the clock drift episode of a
// device, recorded once: the claim re-reads the clock state in the event's transaction and records nothing when
// another delivery got there first or a newer check-in changed the offset meanwhile; the update re-checks the offset,
// so a check-in that commits between the read and the update cannot open or close the episode on a stale offset. Only an active device raises an
// episode; an open one is closed in every state, so a device that was quarantined while drifting does not keep it.
func (d *DeviceReports) recordClockDrift(ctx context.Context, deviceID uuid.UUID, raise bool) error {
	spec := ActionSpec{Code: audit.CodeDeviceClockDriftCleared, Target: &audit.Target{Type: "device", ID: deviceID.String()}}
	if raise {
		spec.Code = audit.CodeDeviceClockDrift
	}
	_, err := d.runner.RecordOnceWith(ctx, spec, func(ctx context.Context, q *pgstore.Queries, rec Recorder) (bool, error) {
		clock, err := q.GetDeviceClockState(ctx, deviceID)
		if err != nil {
			return false, notFound(err)
		}
		up, down := clockTransition(clock)
		if up != raise || down == raise {
			return false, nil
		}
		if d.afterClockRead != nil {
			if err := d.afterClockRead(ctx); err != nil {
				return false, err
			}
		}
		offset := *clock.ClockOffsetS
		rec.SetParam("offset_s", offset)
		if !raise {
			rec.SetParam("threshold_s", int64(device.DriftClearThreshold/time.Second))
			rec.SetParam("since", audit.Timestamp(*clock.ClockDriftSince).Format(time.RFC3339Nano))
			n, err := q.ClearClockDrift(ctx, pgstore.ClearClockDriftParams{DeviceID: deviceID, ThresholdS: int64(device.DriftClearThreshold / time.Second)})
			return n == 1, err
		}
		dev, err := q.GetDevice(ctx, deviceID)
		if err != nil || dev.State != device.StateActive {
			return false, notFound(err)
		}
		rec.SetParam("threshold_s", int64(device.DriftThreshold/time.Second))
		if clock.LastContactAt != nil {
			rec.SetParam("last_contact_at", audit.Timestamp(*clock.LastContactAt).Format(time.RFC3339Nano))
		}
		now := d.now()
		n, err := q.SetClockDrift(ctx, pgstore.SetClockDriftParams{Now: &now, DeviceID: deviceID, ThresholdS: int64(device.DriftThreshold / time.Second)})
		return n == 1, err
	})
	return err
}

// HealthComponents reads health.components (plan M8d decision 52): the installed version per component, "" for one
// that is not installed; nil when the agent reported none.
func HealthComponents(health json.RawMessage) map[string]string {
	var h struct {
		Components map[string]string `json:"components"`
	}
	if json.Unmarshal(health, &h) != nil || h.Components == nil {
		return nil
	}
	out := make(map[string]string, len(components.Names))
	for _, name := range components.Names {
		if v, ok := h.Components[name]; ok {
			if s, ok := boundedString(v); ok {
				out[name] = s
			}
		}
	}
	return out
}

// ComponentTargets returns the platform's component targets by component.
func ComponentTargets(ctx context.Context, q *pgstore.Queries) (map[string]string, error) {
	rows, err := q.ListComponentTargets(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(rows))
	for _, r := range rows {
		out[r.Component] = r.Version
	}
	return out, nil
}

// ReportedHostname reads health.hostname (plan M8h decision 9); false when it is absent, empty or not a valid
// reported hostname, so a malformed value never fails the check-in and leaves device.hostname alone.
func ReportedHostname(health json.RawMessage) (string, bool) {
	var h struct {
		Hostname string `json:"hostname"`
	}
	if json.Unmarshal(health, &h) != nil || h.Hostname == "" || device.ValidateReported(h.Hostname) != nil {
		return "", false
	}
	return h.Hostname, true
}

// RootVolume is the LUKS UUID of the root volume a device reports in health.disk (PDK-009).
func RootVolume(d *protocol.DiskHealth) (uuid.UUID, bool) {
	if d == nil {
		return uuid.UUID{}, false
	}
	for _, v := range d.Volumes {
		if id, err := uuid.Parse(v.UUID); v.Root && err == nil {
			return id, true
		}
	}
	return uuid.UUID{}, false
}

// QuarantineClone quarantines an active device whose sequence numbers diverged and records device.clone_suspected
// (architecture §6.4). A device that is not active any more is left alone, so a clone produces exactly one event.
func (d *DeviceReports) QuarantineClone(ctx context.Context, hb ingest.Heartbeat) (bool, error) {
	active := false
	err := d.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		dev, err := q.GetDevice(ctx, hb.DeviceID)
		active = err == nil && dev.State == device.StateActive
		return notFound(err)
	})
	if err != nil || !active {
		return false, err
	}
	spec := ActionSpec{
		Code:   audit.CodeDeviceCloneSuspected,
		Target: &audit.Target{Type: "device", ID: hb.DeviceID.String()},
		Params: map[string]any{"reported_seq": hb.ReportedSeq, "issued_seq": hb.ExpectedSeq},
	}
	err = d.runner.RunTx(ctx, ScopeOrg, spec, func(ctx context.Context, q *pgstore.Queries, rec Recorder) error {
		if _, err := TransitionDevice(ctx, q, rec, device.ActionQuarantine, hb.DeviceID); err != nil {
			return err
		}
		org, err := orgOf(ctx)
		if err != nil {
			return err
		}
		return UpsertTamperFinding(ctx, q, org, hb.DeviceID, audit.CodeDeviceCloneSuspected, "", rec.ActionID(), d.now())
	})
	return err == nil, err
}

// RetireUninstalled retires an active device that reported its removal (plan M8d decision 41): device.retired with
// the system as actor and the param reason uninstalled, retired_reason uninstalled. It is recorded once, keyed on
// uninstalled_at IS NOT NULL AND state = 'active' under the device's row lock, so a redelivered or concurrent report
// records nothing.
func (d *DeviceReports) RetireUninstalled(ctx context.Context, deviceID uuid.UUID) (bool, error) {
	spec := SpecDeviceRetire
	spec.Target = &audit.Target{Type: "device", ID: deviceID.String()}
	spec.Params = map[string]any{"reason": device.RetiredUninstalled}
	return d.runner.RecordOnceWith(ctx, spec, func(ctx context.Context, q *pgstore.Queries, rec Recorder) (bool, error) {
		dev, err := q.LockDevice(ctx, deviceID)
		if err != nil {
			return false, notFound(err)
		}
		if dev.State != device.StateActive || dev.UninstalledAt == nil {
			return false, nil
		}
		if _, err := TransitionDevice(ctx, q, rec, device.ActionRetire, deviceID); err != nil {
			return false, err
		}
		reason := device.RetiredUninstalled
		return true, q.SetDeviceRetiredReason(ctx, pgstore.SetDeviceRetiredReasonParams{ID: deviceID, Reason: &reason})
	})
}

// eventCodes maps the closed set of device event types to audit codes.
var eventCodes = map[string]audit.Code{
	protocol.EventBundleApplied:        audit.CodeDeviceBundleApplied,
	protocol.EventBundleRejected:       audit.CodeDeviceBundleRejected,
	protocol.EventConfigDriftCorrected: audit.CodeDeviceConfigDriftCorrected,
	protocol.EventAgentUpdated:         audit.CodeDeviceAgentUpdated,
	protocol.EventAgentUpdateFailed:    audit.CodeDeviceAgentUpdateFailed,
	protocol.EventAgentRolledBack:      audit.CodeDeviceAgentRolledBack,
	protocol.EventAgentEventsDropped:   audit.CodeDeviceAgentEventsDropped,
	// Failed outcomes switch to device.supervisor_update_failed in eventEntry (ADR 0024 pattern).
	protocol.EventAgentSupervisorUpdated: audit.CodeDeviceSupervisorUpdated,
	protocol.EventAgentUninstalled:       audit.CodeDeviceUninstalled,

	protocol.EventLoginApplied:               audit.CodeDeviceLoginApplied,
	protocol.EventLoginApplyFailed:           audit.CodeDeviceLoginApplyFailed,
	protocol.EventLoginNSSShield:             audit.CodeDeviceLoginNSSShield,
	protocol.EventUserLockApplied:            audit.CodeDeviceUserLockApplied,
	protocol.EventLoginsSuspensionApplied:    audit.CodeDeviceLoginsSuspensionApplied,
	protocol.EventSudoApplyFailed:            audit.CodeDeviceSudoApplyFailed,
	protocol.EventSudoUserUnresolved:         audit.CodeDeviceSudoUserUnresolved,
	protocol.EventTamperSudoGroupMember:      audit.CodeDeviceTamperSudoGroupMember,
	protocol.EventTamperSudoersDFile:         audit.CodeDeviceTamperSudoersDFile,
	protocol.EventTamperSudoersChanged:       audit.CodeDeviceTamperSudoersChanged,
	protocol.EventTamperProtectedFileChanged: audit.CodeDeviceTamperProtectedFileChanged,

	protocol.EventLocalAdminRotated:        audit.CodeLocalAdminRotated,
	protocol.EventLocalAdminRotationFailed: audit.CodeLocalAdminRotationFailed,
	protocol.EventLocalAdminLogin:          audit.CodeLocalAdminLogin,
	protocol.EventTamperLocalAdminChanged:  audit.CodeDeviceTamperLocalAdminChanged,

	protocol.EventTamperKeyslotChanged: audit.CodeDeviceTamperKeyslotChanged,

	protocol.EventRevocationTrustPinnedTOFU: audit.CodeDeviceRevocationTrustPinnedTOFU,
	protocol.EventRevocationRefused:         audit.CodeDeviceRevocationRefused,

	protocol.EventTamperServiceStopped: audit.CodeDeviceTamperServiceStopped,

	protocol.EventUpdatesRun: audit.CodeDeviceUpdatesRun,

	protocol.EventDiskConversionPrepared:  audit.CodeDeviceDiskConversionPrepared,
	protocol.EventDiskConversionStarted:   audit.CodeDeviceDiskConversionStarted,
	protocol.EventDiskConversionCompleted: audit.CodeDeviceDiskConversionCompleted,
	protocol.EventDiskConversionFailed:    audit.CodeDeviceDiskConversionFailed,
	protocol.EventDiskConversionAborted:   audit.CodeDeviceDiskConversionAborted,

	protocol.EventDiskConversionNeutralizeFailed:    audit.CodeDeviceDiskConversionNeutralizeFailed,
	protocol.EventDiskConversionUnlockRestoreFailed: audit.CodeDeviceDiskConversionUnlockRestoreFailed,

	protocol.EventSoftwareInstalled:   audit.CodeDeviceSoftwareInstalled,
	protocol.EventSoftwareReinstalled: audit.CodeDeviceSoftwareReinstalled,
	protocol.EventSoftwareRemoved:     audit.CodeDeviceSoftwareRemoved,
	protocol.EventSoftwareApplyFailed: audit.CodeDeviceSoftwareApplyFailed,
	protocol.EventSoftwareSelfService: audit.CodeDeviceSoftwareSelfService,
	// The worker opens the request in the event's claim (plan M13c decision 9, softwareRequestEntry).
	protocol.EventSoftwareRequest: audit.CodeDeviceSoftwareRequested,
	// The worker closes the open request in the event's claim (PDK-811b, softwareRequestEntry).
	protocol.EventSoftwareRequestWithdrawn: audit.CodeDeviceSoftwareRequestWithdrawn,

	protocol.EventRebootDeferred:  audit.CodeDeviceRebootDeferred,
	protocol.EventRebootPerformed: audit.CodeDeviceRebootPerformed,
	protocol.EventRebootFailed:    audit.CodeDeviceRebootFailed,

	protocol.EventNetworkProfileDisabled: audit.CodeDeviceNetworkProfileDisabled,
	protocol.EventNetworkProfileEnabled:  audit.CodeDeviceNetworkProfileEnabled,
}

// RecordEvent records one device event as an audit event with the device as actor, once per (device, event_seq).
// It reports whether the event was new.
func (d *DeviceReports) RecordEvent(ctx context.Context, deviceID uuid.UUID, ev protocol.Event) (bool, error) {
	if ev.Type == protocol.EventSessionLogin {
		return true, d.recordSessionLogin(ctx, deviceID, ev)
	}
	now := d.now()
	entry, ok := eventEntry(deviceID, ev, now)
	entry = d.softwareRequestEntry(entry, deviceID, ev, now)
	if !ok {
		return false, nil // the gateway admits only known types; anything else is ignored
	}
	return d.runner.recordOnceEntry(ctx, entry)
}

// RecordEvents is RecordEvent for the events of one ingest message, session logins included, in one transaction
// (ActionRunner.RecordOnceBatch); receivedAt is when the gateway received the message (zero: unknown, now is used).
// An event of a type outside the closed set, from a newer agent, only claims its number so that gap detection does not
// report it as lost (PDK-995). An error means that some event could not be recorded; the others are, and a redelivery
// skips them by (device_id, event_seq).
func (d *DeviceReports) RecordEvents(ctx context.Context, deviceID uuid.UUID, receivedAt time.Time, events []protocol.Event) error {
	_, err := d.RecordEventBatch(ctx, deviceID, receivedAt, events)
	return err
}

// RecordEventBatch is RecordEvents that also lists the types, cleaned for a log line, of the unknown events whose
// numbers this call claimed, so the caller reports each one once even when the message is redelivered.
func (d *DeviceReports) RecordEventBatch(ctx context.Context, deviceID uuid.UUID, receivedAt time.Time, events []protocol.Event) (unknown []string, err error) {
	if receivedAt.IsZero() {
		receivedAt = d.now()
	}
	entries := make([]OnceEntry, 0, len(events))
	var claims []*unknownClaim
	for _, ev := range events {
		entry, ok := eventEntry(deviceID, ev, receivedAt)
		entry = d.softwareRequestEntry(entry, deviceID, ev, receivedAt)
		if ev.Type == protocol.EventSessionLogin {
			entry, ok = sessionLoginEntry(deviceID, ev, receivedAt, d.now()), true
		}
		if !slices.Contains(protocol.EventTypes, ev.Type) {
			c := &unknownClaim{eventType: ev.Type}
			claims = append(claims, c)
			entry, ok = unknownEventEntry(deviceID, ev, receivedAt, c), true
		}
		if ok {
			entries = append(entries, entry)
		}
	}
	if len(entries) == 0 {
		return nil, nil
	}
	entries = softwareRequestOrderLock(entries, deviceID, events)
	_, err = d.runner.RecordOnceBatch(ctx, entries)
	for _, c := range claims {
		if c.fresh {
			unknown = append(unknown, cleanEventType(c.eventType))
		}
	}
	return unknown, err
}

// unknownClaim is whether the claim of an unknown event's number was new in its last (committed or fallback) attempt.
type unknownClaim struct {
	eventType string
	fresh     bool
}

// unknownEventEntry is the unaudited batch entry of an event of an unknown type: the claim of its (device, event_seq)
// only, because the closed audit registry has no code for a type this server does not know.
func unknownEventEntry(deviceID uuid.UUID, ev protocol.Event, receivedAt time.Time, c *unknownClaim) OnceEntry {
	return OnceEntry{Claim: func(ctx context.Context, q *pgstore.Queries) (bool, error) {
		c.fresh = false
		n, err := q.InsertDeviceEventSeen(ctx, pgstore.InsertDeviceEventSeenParams{
			DeviceID: deviceID, EventSeq: ev.EventSeq, OrganizationID: mustOrg(ctx), ReceivedAt: &receivedAt,
		})
		if err != nil {
			return false, err
		}
		c.fresh = n == 1
		return false, nil
	}}
}

// cleanEventType bounds a device-chosen event type for a log line.
func cleanEventType(t string) string {
	t = stripControls(t)
	if len(t) > maxEventTypeLog {
		t = strings.ToValidUTF8(t[:maxEventTypeLog], "")
	}
	return t
}

// eventEntry is the audited action of a device event and the claim of its (device, event_seq), received by the gateway
// at receivedAt; false for a type that is not audited.
func eventEntry(deviceID uuid.UUID, ev protocol.Event, receivedAt time.Time) (OnceEntry, bool) {
	code, ok := eventCodes[ev.Type]
	if !ok {
		return OnceEntry{}, false
	}
	params := eventParams(ev)
	// The agent carries a failed rollback in agent.update_failed so that older servers accept it (ADR 0024).
	if ev.Type == protocol.EventAgentUpdateFailed && params["outcome"] == outcomeRollbackFailed {
		code = audit.CodeDeviceAgentRollbackFailed
	}
	if ev.Type == protocol.EventAgentSupervisorUpdated && params["outcome"] != protocol.SupervisorOutcomeUpdated {
		code = audit.CodeDeviceSupervisorUpdateFailed
	}
	// The adoption of a cancelled conversion moves it like any start, but is recorded as such (plan M8e amendment
	// 2026-10-30).
	if ev.Type == protocol.EventDiskConversionStarted && params["after_cancel"] == true {
		code = audit.CodeDeviceDiskConversionCompletedAfterCancel
	}
	spec := ActionSpec{
		Code:   code,
		Actor:  &audit.Actor{Type: audit.ActorDevice, ID: deviceID.String()},
		Target: &audit.Target{Type: "device", ID: deviceID.String()},
		Params: params,
	}
	return OnceEntry{Spec: spec, Refusal: selfServiceRefusal(ev.Type, params), After: tamperFindingAfter(deviceID, code, ev.Data, receivedAt), Claim: func(ctx context.Context, q *pgstore.Queries) (bool, error) {
		org, err := orgOf(ctx)
		if err != nil {
			return false, err
		}
		n, err := q.InsertDeviceEventSeen(ctx, pgstore.InsertDeviceEventSeenParams{
			DeviceID: deviceID, EventSeq: ev.EventSeq, OrganizationID: org, ReceivedAt: &receivedAt,
		})
		if err != nil || n != 1 {
			return false, err
		}
		if from, to, ok := droppedRange(ev.Type, ev.EventSeq, spec.Params); ok {
			if err := q.InsertDeviceEventDropped(ctx, pgstore.InsertDeviceEventDroppedParams{
				DeviceID: deviceID, FromSeq: from, ToSeq: to, OrganizationID: org,
			}); err != nil {
				return false, err
			}
		}
		if outcome, ok := updateOutcome(ev.Type, spec.Params); ok {
			if version, ok := spec.Params["version"].(string); ok {
				err = q.InsertAgentUpdateReport(ctx, pgstore.InsertAgentUpdateReportParams{
					DeviceID: deviceID, OrganizationID: org, Version: version, Outcome: outcome,
				})
			}
		}
		// The device's report of a requested version ends the update-now request (plan M8d decision 29) — once its
		// supervisor result arrived, when the supervisor or fleetd still have to follow (review finding 5).
		if err == nil && endsUpdateRequest(ev.Type) {
			if version, ok := spec.Params["version"].(string); ok {
				err = clearUpdateRequest(ctx, q, deviceID, ev.Type, version)
			}
		}
		// The removal report marks the device; the report consumer retires it (plan M8d decision 41).
		if ev.Type == protocol.EventAgentUninstalled && err == nil {
			err = markUninstalled(ctx, q, deviceID, ev, spec.Params)
		}
		if slices.Contains(conversionEvents, ev.Type) && err == nil {
			err = applyConversionEvent(ctx, q, deviceID, ev.Type, spec.Params)
		}
		if area := loginStateArea(ev.Type, spec.Params); area != "" && err == nil {
			err = setLoginState(ctx, q, deviceID, org, area, ev, spec.Params)
		}
		if strings.HasPrefix(ev.Type, "network.") && err == nil {
			err = setNetworkState(ctx, q, deviceID, org, ev, spec.Params)
		}
		if configStatusEvent(ev.Type) && err == nil {
			err = recordConfigStatus(ctx, q, org, deviceID, ev, receivedAt)
		}
		if g, ok := spec.Params["generation"].(int64); ok && ev.Type == protocol.EventLocalAdminRotated && err == nil && g > 0 && g <= 1<<31-1 {
			_, err = q.ActivateEscrowGeneration(ctx, pgstore.ActivateEscrowGenerationParams{
				DeviceID: deviceID, Kind: escrow.KindAdminPassword, Generation: int32(g), ActivatedAt: ev.OccurredAt, //nolint:gosec // bounded above
			})
		}
		return true, err
	}}, true
}

// selfServiceRefusal is the audit outcome of a software.self_service event (plan M13b decision 18): nil for a succeeded
// operation, otherwise a failure with the device's outcome as error code; an outcome that is missing or unknown is a
// failure too. Every other type is nil.
func selfServiceRefusal(eventType string, params map[string]any) error {
	if eventType != protocol.EventSoftwareSelfService {
		return nil
	}
	switch params["outcome"] {
	case protocol.SelfServiceSucceeded:
		return nil
	case protocol.SelfServiceRefused:
		return problem.SelfServiceRefused
	}
	return problem.SelfServiceFailed
}

// droppedRange is the range of event numbers an agent.events_dropped event with number eventSeq declares (plan M8b
// decision 19); false for another type or a range that is missing or not 1 ≤ from_seq ≤ to_seq < eventSeq. The agent
// numbers the event after the range it dropped, so a range up to or beyond its own number was never assigned and
// would only switch gap detection off for the device (PDK-108 review 1).
func droppedRange(eventType string, eventSeq int64, params map[string]any) (from, to int64, ok bool) {
	if eventType != protocol.EventAgentEventsDropped {
		return 0, 0, false
	}
	from, okFrom := params["from_seq"].(int64)
	to, okTo := params["to_seq"].(int64)
	return from, to, okFrom && okTo && 1 <= from && from <= to && to < eventSeq
}

// recordSessionLogin notes that a user logged in on a device (device_user_seen, plan M3a decision 10); logins are not
// audited (privacy, volume). Its number is claimed like that of every other event, so a redelivered event changes
// nothing and a malformed one only claims its number.
func (d *DeviceReports) recordSessionLogin(ctx context.Context, deviceID uuid.UUID, ev protocol.Event) error {
	now := d.now()
	entry := sessionLoginEntry(deviceID, ev, now, now)
	return d.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		_, err := entry.Claim(ctx, q)
		return err
	})
}

// sessionLoginEntry is the unaudited batch entry of a session login received by the gateway at receivedAt: the claim
// of its (device, event_seq), so gap detection sees its number (plan M8b decision 20, PDK-476), and, only when the
// claim is new and the event well-formed, an upsert of device_user_seen and, while the organization records its login
// history, a device_login_event row (plan M8d decision 16). A malformed event, including a username with control
// characters, claims its number only. The login time comes from the device: it is capped at the
// server's time plus protocol.MaxClockSkew, so retention can delete every row (PDK-223 review 1 finding 4). The
// setting is read in the inserting transaction under the shared login history lock, so a switch-off that commits
// first prevents the insert and one that commits later deletes the row (finding 3); a login before the switch-on, or
// older than the retention window, is not stored (finding 13).
func sessionLoginEntry(deviceID uuid.UUID, ev protocol.Event, receivedAt, now time.Time) OnceEntry {
	var login protocol.SessionLogin
	valid := json.Unmarshal(ev.Data, &login) == nil
	username := strings.ToLower(strings.TrimSpace(login.Username))
	valid = valid && username != "" && len(username) <= maxParamString && stripControls(username) == username
	at := login.At
	if at.IsZero() || at.After(ev.OccurredAt.Add(time.Minute)) {
		at = ev.OccurredAt
	}
	if latest := now.Add(protocol.MaxClockSkew); at.IsZero() || at.After(latest) {
		at = latest
	}
	return OnceEntry{Claim: func(ctx context.Context, q *pgstore.Queries) (bool, error) {
		n, err := q.InsertDeviceEventSeen(ctx, pgstore.InsertDeviceEventSeenParams{
			DeviceID: deviceID, EventSeq: ev.EventSeq, OrganizationID: mustOrg(ctx), ReceivedAt: &receivedAt,
		})
		if err != nil {
			return false, err
		}
		if n != 1 {
			slog.DebugContext(ctx, "session.login already recorded", "device_id", deviceID, "event_seq", ev.EventSeq)
			return false, nil
		}
		if !valid {
			// The username stays out of the line: it is device-chosen and failed validation.
			slog.WarnContext(ctx, "session.login ignored: malformed event", "device_id", deviceID, "event_seq", ev.EventSeq)
			return false, nil
		}
		if err := q.UpsertDeviceUserSeen(ctx, pgstore.UpsertDeviceUserSeenParams{
			OrganizationID: mustOrg(ctx), DeviceID: deviceID, Username: username, LastSeenAt: at.UTC(),
		}); err != nil {
			return false, err
		}
		slog.DebugContext(ctx, "session.login recorded", "device_id", deviceID, "event_seq", ev.EventSeq)
		if err := q.LockLoginHistoryShared(ctx); err != nil {
			return false, err
		}
		s, err := q.GetLoginSettings(ctx)
		if err != nil || !s.LoginHistoryEnabled {
			return false, err
		}
		if (s.LoginHistoryEnabledAt != nil && at.Before(*s.LoginHistoryEnabledAt)) ||
			at.Before(now.AddDate(0, 0, -int(s.LoginHistoryDays))) {
			return false, nil
		}
		return false, q.InsertDeviceLoginEvent(ctx, pgstore.InsertDeviceLoginEventParams{
			ID: uuid.Must(uuid.NewV7()), OrganizationID: mustOrg(ctx), DeviceID: deviceID, Username: username, At: at.UTC(),
		})
	}}
}

// loginStateArea is the area of device_status.login_state an event updates: "login" for login.*, "sudo" for
// sudo.* (plan M3b decision 17), "local_admin" for the outcome of a rotation (plan M4a decision 17), "disk" for a
// keyslot change (plan M4b decision 14), "updates_regular" or "updates_security" for the last run of that kind (plan
// M5b decision 12), "" for every other event.
func loginStateArea(typ string, params map[string]any) string {
	if typ == protocol.EventUpdatesRun {
		switch kind := params["kind"]; kind {
		case protocol.UpdatesKindRegular, protocol.UpdatesKindSecurity:
			return "updates_" + kind.(string)
		}
		return ""
	}
	if typ == protocol.EventLocalAdminRotated || typ == protocol.EventLocalAdminRotationFailed {
		return "local_admin"
	}
	if typ == protocol.EventTamperKeyslotChanged {
		return "disk" // the last keyslot change, shown with the disk encryption (plan M4b decision 14)
	}
	area, _, _ := strings.Cut(typ, ".")
	if area == "login" || area == "sudo" {
		return area
	}
	return ""
}

// setLoginState records ev as the latest event of its area unless a newer one is recorded already.
func setLoginState(ctx context.Context, q *pgstore.Queries, deviceID, org uuid.UUID, area string, ev protocol.Event, params map[string]any) error {
	state, err := json.Marshal(map[string]any{"type": ev.Type, "occurred_at": params["occurred_at"], "params": params})
	if err != nil {
		return err
	}
	return q.SetDeviceLoginState(ctx, pgstore.SetDeviceLoginStateParams{DeviceID: deviceID, OrganizationID: org, Area: area, State: state})
}

// setNetworkState records ev as the newest network.* event of its profile unless a newer one is recorded already (plan
// M22 decision 101 point 5); the attention kind network_profile_disabled reads it. A network.profile_disabled is stored
// only for a WireGuard profile of the organization and a network.profile_enabled only for a profile that has a value,
// so that a device cannot grow the object beyond the organization's profiles; the audit event is recorded either way.
func setNetworkState(ctx context.Context, q *pgstore.Queries, deviceID, org uuid.UUID, ev protocol.Event, params map[string]any) error {
	raw, _ := params["profile_id"].(string)
	profile, err := uuid.Parse(raw)
	if err != nil || profile.String() != raw {
		return nil
	}
	var known bool
	switch ev.Type {
	case protocol.EventNetworkProfileDisabled:
		known, err = q.WireGuardProfileExists(ctx, profile)
	case protocol.EventNetworkProfileEnabled:
		known, err = q.DeviceNetworkStateHas(ctx, pgstore.DeviceNetworkStateHasParams{DeviceID: deviceID, ProfileID: raw})
	}
	if err != nil || !known {
		return err
	}
	state, err := json.Marshal(map[string]any{"type": ev.Type, "occurred_at": params["occurred_at"], "params": params})
	if err != nil {
		return err
	}
	return q.SetDeviceNetworkState(ctx, pgstore.SetDeviceNetworkStateParams{DeviceID: deviceID, OrganizationID: org, ProfileID: raw, State: state})
}

// updateOutcomes are the agent update events the rollout evaluation counts (agent_update_report.outcome).
var updateOutcomes = map[string]string{
	protocol.EventAgentUpdated:      "updated",
	protocol.EventAgentUpdateFailed: "update_failed",
	protocol.EventAgentRolledBack:   "rolled_back",
}

// outcomeDowngradeRefused is the supervisor's outcome for a release that is not newer than the active agent
// (agent/internal/update.OutcomeDowngradeRefused).
const outcomeDowngradeRefused = "downgrade_refused"

// outcomeRollbackFailed is the supervisor's outcome for a release that failed its probation and whose flip back failed
// (agent/internal/update.OutcomeRollbackFailed, ADR 0024); it is also the agent_update_report outcome.
const outcomeRollbackFailed = "rollback_failed"

// outcomeSupervisorFailed is the agent_update_report outcome of a failed supervisor package upgrade: it counts toward
// the failure threshold of its release's rollout like a failed agent update (ADR 0037 amendment 2026-10-18, PDK-326).
const outcomeSupervisorFailed = "supervisor_failed"

// endsUpdateRequest reports whether a device event can end its update-now request: an agent update outcome or the
// supervisor package result.
func endsUpdateRequest(eventType string) bool {
	_, isUpdate := updateOutcomes[eventType]
	return isUpdate || eventType == protocol.EventAgentSupervisorUpdated
}

// clearUpdateRequest ends the device's update-now request for version. After agent.updated the request stays open
// until the device reports paddock-supervisor at that version, or while fleetd is outdated: under the manual policy only
// an open request lets the device upgrade them (ADR 0037 decision 3); the supervisor's result or the 24-hour expiry
// ends it then. A release without a supervisor package keeps the request until the expiry.
func clearUpdateRequest(ctx context.Context, q *pgstore.Queries, deviceID uuid.UUID, eventType, version string) error {
	if eventType == protocol.EventAgentUpdated {
		status, err := q.GetDeviceStatus(ctx, deviceID)
		if err != nil && !db.IsNoRows(err) {
			return err
		}
		if SupervisorBehind(status, version, false) || slices.Contains(status.ComponentsOutdated, components.Fleetd) {
			return nil
		}
	}
	_, err := q.ClearAgentUpdateRequest(ctx, pgstore.ClearAgentUpdateRequestParams{DeviceID: deviceID, Version: &version})
	return err
}

// SupervisorBehind reports whether the device's last health report names a paddock-supervisor other than version
// (the Debian form 0.1.0~alpha.1 counts as 0.1.0-alpha.1); unknown is what a device without a report counts as. The
// component target is no reference here: it follows the completed rollout only, while the supervisor package of a
// running rollout already reaches the waves (ADR 0037 amendment 2026-10-18).
func SupervisorBehind(status pgstore.DeviceStatus, version string, unknown bool) bool {
	installed, ok := HealthComponents(status.Health)[components.Supervisor]
	if !ok {
		return unknown
	}
	return strings.Replace(installed, "~", "-", 1) != version
}

// updateOutcome returns the agent_update_report outcome of an agent update event, if the rollout evaluation counts
// it. A refused downgrade never counts toward the failure rate (PDK-025): the device keeps its newer agent, so the
// release did not fail on it. A failed rollback is recorded as such, so the counts take it once with a later
// rolled_back of the same device. A supervisor upgrade that failed its local health (install_failed, rolled_back)
// counts as supervisor_failed; a rollback only because the server was unreachable (rolled_back_unreachable) does not:
// a server outage is no defect of the release (ADR 0037 amendment 2026-10-18, review 2 finding B).
func updateOutcome(eventType string, params map[string]any) (string, bool) {
	if eventType == protocol.EventAgentSupervisorUpdated {
		outcome := params["outcome"]
		return outcomeSupervisorFailed, outcome == protocol.SupervisorOutcomeInstallFailed || outcome == protocol.SupervisorOutcomeRolledBack
	}
	outcome, ok := updateOutcomes[eventType]
	if !ok || params["outcome"] == outcomeDowngradeRefused {
		return "", false
	}
	if eventType == protocol.EventAgentUpdateFailed && params["outcome"] == outcomeRollbackFailed {
		return outcomeRollbackFailed, true
	}
	return outcome, true
}

// Bounds of the device-reported values copied into audit params.
const (
	maxParamString = 256
	// maxEventTypeLog bounds the unknown event type in a log line; known types are at most 40 bytes.
	maxEventTypeLog = 64
	maxParamList    = 50
)

// eventParams copies the documented fields of an event (audit.deviceEventParams) with bounded sizes; other data a
// device sends is not recorded.
func eventParams(ev protocol.Event) map[string]any {
	params := map[string]any{"event_seq": ev.EventSeq, "occurred_at": audit.Timestamp(ev.OccurredAt).Format(time.RFC3339Nano)}
	var data map[string]any
	if json.Unmarshal(ev.Data, &data) != nil {
		return params
	}
	for _, key := range []string{"bundle_version", "changed", "count", "from_seq", "to_seq", "sessions_locked", "sessions_terminated", "generation", "upgraded",
		"data_bytes", "duration_s", "init_s", "deferrals_used", "max_deferrals", "hold_seconds"} {
		if v, ok := data[key].(float64); ok {
			params[key] = int64(v)
		}
	}
	for _, key := range []string{"reason", "resource", "from_version", "outcome", "stage", "message", "username", "group",
		"file", "quarantined_as", "sha256_before", "sha256_after", "service", "at", "field", "unit",
		"kind", "started_at", "finished_at", "result", "error", "volume", "command_id", "mode", "local_admin", "tpm",
		"conversion_id", "layout", "init_result", "by", "state", "package", "intent", "catalog_entry_id", "source",
		"user", "entry_id", "flatpak_ref", "scope", "action", "pending_since", "profile_id"} {
		if v, ok := boundedString(data[key]); ok {
			params[key] = v
		}
	}
	for _, key := range []string{"removed", "reboot_required", "after_cancel"} {
		if v, ok := data[key].(bool); ok {
			params[key] = v
		}
	}
	if changed, ok := data["changed"].([]any); ok { // login.applied: what changed
		params["changed"] = boundedStrings(changed)
	}
	switch v := data["version"].(type) { // a bundle version (number) or an agent version (string)
	case float64:
		params["bundle_version"] = int64(v)
	case string:
		if s, ok := boundedString(v); ok {
			params["version"] = s
		}
	}
	if ids, ok := data["resource_ids"].([]any); ok {
		params["resource_ids"] = boundedStrings(ids)
	}
	for _, key := range []string{"before", "after", "held_back"} { // keyslot kinds, packages kept back
		if kinds, ok := data[key].([]any); ok {
			params[key] = boundedStrings(kinds)
		}
	}
	if steps, ok := data["steps"].(map[string]any); ok { // agent.uninstalled
		params["steps"] = boundedSteps(steps)
	}
	if errs, ok := data["errors"].([]any); ok {
		out := []map[string]string{}
		for _, e := range errs[:min(len(errs), maxParamList)] {
			m, _ := e.(map[string]any)
			id, okID := boundedString(m["id"])
			msg, okMsg := boundedString(m["message"])
			if okID && okMsg {
				out = append(out, map[string]string{"id": id, "message": msg})
			}
		}
		params["errors"] = out
	}
	return params
}

// errUninstallResultPending: the removal report arrived before the worker recorded the command's result (separate
// queues); the event batch is retried until the result is recorded or the command expires.
var errUninstallResultPending = errors.New("uninstall report before its command result; retrying")

// markUninstalled sets device.uninstalled_at and keeps the reported outcome with the uninstall command — only for the
// device's open request whose command succeeded (review finding 2). Any other report (unsolicited, after a cancel, for
// another command) stays an audit event of the device and does not retire it.
func markUninstalled(ctx context.Context, q *pgstore.Queries, deviceID uuid.UUID, ev protocol.Event, params map[string]any) error {
	cmd, err := uuid.Parse(fmt.Sprint(params["command_id"]))
	if err != nil {
		slog.WarnContext(ctx, "removal report without a command ID; audited, device not retired", "device_id", deviceID)
		return nil
	}
	// The agent could not start the helper (plan M8d decision 39): nothing was removed, and the request ends so that
	// an administrator can request it again.
	if params["outcome"] == protocol.UninstallHelperFailed {
		_, err = q.EndFailedUninstall(ctx, pgstore.EndFailedUninstallParams{ID: deviceID, CommandID: cmd})
		return err
	}
	outcome := map[string]any{}
	for _, key := range []string{"outcome", "local_admin", "tpm"} {
		if v, ok := params[key]; ok {
			outcome[key] = v
		}
	}
	raw, err := json.Marshal(outcome)
	if err != nil {
		return err
	}
	n, err := q.MarkDeviceUninstalled(ctx, pgstore.MarkDeviceUninstalledParams{DeviceID: deviceID, CommandID: cmd,
		UninstalledAt: ev.OccurredAt, Outcome: raw})
	if err != nil || n == 1 {
		return err
	}
	pending, err := q.UninstallResultPending(ctx, pgstore.UninstallResultPendingParams{DeviceID: deviceID, CommandID: cmd})
	if err != nil {
		return err
	}
	if pending {
		return errUninstallResultPending
	}
	slog.WarnContext(ctx, "removal report without a matching uninstall request; audited, device not retired",
		"device_id", deviceID, "command_id", cmd)
	return nil
}

// boundedSteps copies at most protocol.MaxUninstallSteps bounded name → status pairs of agent.uninstalled.
func boundedSteps(steps map[string]any) map[string]string {
	names := slices.Sorted(maps.Keys(steps))
	out := map[string]string{}
	for _, name := range names[:min(len(names), protocol.MaxUninstallSteps)] {
		k, okK := boundedString(name)
		v, okV := boundedString(steps[name])
		if okK && okV {
			out[k] = v
		}
	}
	return out
}

// boundedStrings copies at most maxParamList bounded strings of a list.
func boundedStrings(list []any) []string {
	out := []string{}
	for _, v := range list[:min(len(list), maxParamList)] {
		if s, ok := boundedString(v); ok {
			out = append(out, s)
		}
	}
	return out
}

// boundedString is a device-supplied string without C0 control characters other than tab, newline and carriage
// return: PostgreSQL rejects NUL in jsonb and text, and one such event failed its whole batch (N2 review).
func boundedString(v any) (string, bool) {
	s, ok := v.(string)
	if !ok {
		return "", false
	}
	s = stripControls(s)
	return s, len(s) <= maxParamString
}

// stripControls drops the C0 control characters of s except tab, newline and carriage return.
func stripControls(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 && r != '\t' && r != '\n' && r != '\r' {
			return -1
		}
		return r
	}, s)
}
