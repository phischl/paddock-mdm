package device

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/pkg/command"
	"github.com/phischl/paddock-mdm/pkg/dsse"
	"github.com/phischl/paddock-mdm/pkg/protocol"
	"github.com/phischl/paddock-mdm/pkg/revocation"
	"github.com/phischl/paddock-mdm/pkg/secretbox"
	"github.com/phischl/paddock-mdm/server/internal/devicecache"
	"github.com/phischl/paddock-mdm/server/internal/domain/agentrelease"
	domaindevice "github.com/phischl/paddock-mdm/server/internal/domain/device"
	"github.com/phischl/paddock-mdm/server/internal/domain/enrollment"
	"github.com/phischl/paddock-mdm/server/internal/ingest"
	"github.com/phischl/paddock-mdm/server/internal/platform/mq"
)

// enroll accepts an enrollment request: proof of possession of the new key, token lookup in et:, enr: written as
// processing, ingest.enroll published (plan M2a decision 10).
func (g *gateway) enroll(w http.ResponseWriter, r *http.Request) {
	s, err := g.readSigned(w, r, maxBody)
	if err != nil {
		g.fail(w, r, err)
		return
	}
	var req protocol.EnrollRequest
	if err := decodeJSON(s.body, &req); err != nil {
		g.fail(w, r, err)
		return
	}
	spki, err := base64.StdEncoding.DecodeString(req.PublicKey)
	if err != nil {
		g.fail(w, r, errInvalidRequest.with("public_key must be standard base64"))
		return
	}
	if err := g.authenticateEnrollment(r.Context(), r, s, spki); err != nil {
		g.fail(w, r, err)
		return
	}
	if err := validateEnroll(req); err != nil {
		g.fail(w, r, err)
		return
	}
	hash := enrollment.HashSecret(req.Token)
	tok, ok, err := g.d.Cache.Token(r.Context(), hash)
	if err != nil {
		g.fail(w, r, err)
		return
	}
	if !ok || !tok.Usable(g.d.Now()) {
		g.fail(w, r, errInvalidToken.with("unknown, revoked or expired enrollment token"))
		return
	}
	id := uuid.Must(uuid.NewV7())
	msg := ingest.Enroll{
		EnrollmentID: id, OrganizationID: tok.OrganizationID, TokenSHA256: hash, KeyID: s.headers.KeyID, PublicKey: spki,
		KeyProtection: req.KeyProtection, Hostname: req.Hostname, HardwareUUID: req.HardwareUUID, MachineID: req.MachineID,
		OSRelease: req.OSRelease, AgentVersion: req.AgentVersion, EnrollmentMethod: req.EnrollmentMethod, ReceivedAt: g.d.Now().UTC(),
	}
	body, err := json.Marshal(msg)
	if err != nil {
		g.fail(w, r, err)
		return
	}
	entry := devicecache.Enrollment{KeyID: s.headers.KeyID, PublicKey: spki, OrganizationID: tok.OrganizationID, Status: protocol.EnrollProcessing}
	if err := g.d.Cache.PutEnrollment(r.Context(), id, entry, g.d.Now()); err != nil {
		g.fail(w, r, err)
		return
	}
	if err := g.publish(r.Context(), mq.ExchangeIngest, mq.Message{
		RoutingKey: mq.IngestRoutingKey(mq.IngestEnroll, tok.OrganizationID), MessageID: id.String(), Body: body,
	}); err != nil {
		g.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusAccepted, protocol.EnrollAccepted{EnrollmentID: id.String()})
}

func validateEnroll(req protocol.EnrollRequest) error {
	if req.KeyProtection != protocol.KeyProtectionFile && req.KeyProtection != protocol.KeyProtectionTPM {
		return errInvalidRequest.with("key_protection must be tpm or file")
	}
	if err := domaindevice.ValidateReported(req.Hostname, req.HardwareUUID, req.MachineID, req.AgentVersion); err != nil {
		return errInvalidRequest.with(err.Error())
	}
	if _, _, err := domaindevice.Adoption(req.EnrollmentMethod); err != nil {
		return errInvalidRequest.with(err.Error())
	}
	return nil
}

// enrollStatus answers the status of an enrollment, signed with the enrollment key. Once the worker cached the
// device key, the device state in dk: is authoritative (approval or rejection by an administrator).
func (g *gateway) enrollStatus(w http.ResponseWriter, r *http.Request) {
	s, err := g.readSigned(w, r, maxBody)
	if err != nil {
		g.fail(w, r, err)
		return
	}
	id, err := uuid.Parse(r.PathValue("enrollment_id"))
	if err != nil {
		g.fail(w, r, errNotFound)
		return
	}
	enr, ok, err := g.d.Cache.Enrollment(r.Context(), id)
	if err != nil {
		g.fail(w, r, err)
		return
	}
	if !ok {
		g.fail(w, r, errNotFound)
		return
	}
	if err := g.authenticateEnrollment(r.Context(), r, s, enr.PublicKey); err != nil {
		g.fail(w, r, err)
		return
	}
	if enr.Status == protocol.EnrollRejected && enr.Reason == devicecache.ReasonOrganizationUnavailable {
		g.fail(w, r, errIdentityRevoked.with("the organization is being deleted"))
		return
	}
	out := protocol.EnrollStatus{Status: enr.Status, Reason: enr.Reason}
	if enr.DeviceID != uuid.Nil {
		out.DeviceID = enr.DeviceID.String()
	}
	key, ok, err := g.d.Cache.DeviceKey(r.Context(), enr.KeyID)
	if err != nil {
		g.fail(w, r, err)
		return
	}
	if ok {
		out.DeviceID, out.Reason = key.DeviceID.String(), ""
		out.Status = protocol.EnrollRejected
		if key.Status == devicecache.KeyActive || key.Status == devicecache.KeyQuarantined {
			out.Status = protocol.EnrollActive
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// checkin issues the next sequence number, publishes the heartbeat and points to a newer bundle (plan M2a
// decision 11); it carries the device's pending commands (plan M4a decision 3). A quarantined device gets neither
// a bundle URL nor commands; an agent outside the support window gets the agent update and its
// safety commands only (revocation tokens and delete_self_lock).
func (g *gateway) checkin(w http.ResponseWriter, r *http.Request) {
	dev, err := g.authenticateLeaving(w, r, maxCheckinBody)
	if err != nil {
		g.fail(w, r, err)
		return
	}
	var req protocol.CheckinRequest
	if err := decodeJSON(dev.body, &req); err != nil {
		g.fail(w, r, err)
		return
	}
	expected, known, err := g.d.Cache.LastDelivered(r.Context(), dev.id)
	if err != nil {
		g.fail(w, r, err)
		return
	}
	seq, err := g.d.Cache.NextSeq(r.Context(), dev.id)
	if err != nil {
		g.fail(w, r, err)
		return
	}
	// A failed check-in carries no seq, so the number is taken back (PDK-471). The release is hygiene only: it misses
	// when a retry drew meanwhile, and clone detection compares against delivered numbers, which a failed check-in
	// never raises (PDK-590).
	fail := func(err error) {
		g.releaseSeq(r, dev.id, seq)
		g.fail(w, r, err)
	}
	out := protocol.CheckinResponse{Seq: seq, ServerTime: g.d.Now().UTC(), NextCheckinS: g.d.CheckinDelay(), Commands: []json.RawMessage{}}
	var delivered []uuid.UUID
	// An agent outside the support window gets the update pointer only (ADR 0013 amendment 2026-11-04, plan M16
	// decision 4a): it keeps its last applied state, and a bundle or a command it may not understand never reaches it.
	// The safety commands are the exception: every supported release understands them, a device must never escape a
	// Lock or Destroy by reporting an old agent version, and a disarmed dead man's switch must disarm it too (contract 8;
	// ADR 0013 amendment 2026-11-04, PDK-765).
	outside := g.d.AgentOutsideWindow != nil && g.d.AgentOutsideWindow(req.AgentVersion)
	switch {
	case dev.key.Status == devicecache.KeyOffboarded:
		if out.Commands, _, err = g.commands(r, dev, leavingCommand); err != nil {
			fail(err)
			return
		}
		// The disarm runs before the uninstall, so a refused or failed uninstall leaves a device that can no longer lock
		// itself (amendment n point 4).
		slices.SortStableFunc(out.Commands, func(a, b json.RawMessage) int {
			return cmpBool(commandType(b) == command.TypeDeleteSelfLock, commandType(a) == command.TypeDeleteSelfLock)
		})
		// The organization is gone: no bundle, no agent offer, no time ticket, and no heartbeat to record (plan M17
		// decision 15).
		g.markDelivered(r, dev.id, seq)
		writeJSON(w, http.StatusOK, out)
		return
	case dev.key.Status != devicecache.KeyActive:
	case outside:
		if out.AgentUpdate, err = g.agentUpdate(r, dev, req, true); err != nil {
			fail(err)
			return
		}
		if out.Commands, delivered, err = g.commands(r, dev, safetyCommand); err != nil {
			fail(err)
			return
		}
	default:
		if out.Bundle, err = g.bundleRef(r, dev, req.AppliedBundleVersion); err != nil {
			fail(err)
			return
		}
		if out.AgentUpdate, err = g.agentUpdate(r, dev, req, false); err != nil {
			fail(err)
			return
		}
		if out.Commands, delivered, err = g.commands(r, dev, nil); err != nil {
			fail(err)
			return
		}
	}
	// The time ticket proves the contact to the dead man's switch (plan M4c decision 14); quarantined devices get it
	// too (fail safe). A due pre-signed ticket keeps that proof going while issuance stalls (ADR 0065).
	served, err := g.d.Cache.TimeTicket(r.Context(), dev.key.OrganizationID, g.d.Now(), g.d.TicketLadder)
	if err != nil {
		fail(err)
		return
	}
	out.TimeTicket = served.Envelope
	metricTimeTicketsServed.WithLabelValues(string(served.Source)).Inc()
	if served.Problem != "" {
		metricLadderErrors.WithLabelValues(string(served.Problem)).Inc()
		g.logLadderProblem(r.Context(), served.Problem)
	}
	received := g.d.Now().UTC()
	hb := ingest.Heartbeat{
		DeviceID: dev.id, OrganizationID: dev.key.OrganizationID, ReceivedAt: received,
		AppliedBundleVersion: req.AppliedBundleVersion, AgentVersion: req.AgentVersion, Arch: boundedArch(req.Arch),
		OSRelease:      boundedOSRelease(req.OSRelease),
		SchemaVersions: boundedSchemaVersions(req.SchemaVersions), Health: req.Health,
		EventSeqHigh: req.EventSeqHigh, Seq: seq, ReportedSeq: dev.headers.Seq, ExpectedSeq: expected,
		// Without a cached delivery (upgrade, Valkey loss) nothing is flagged: a counter restored from last_seq can
		// include published but undelivered numbers, and a real clone is caught on the next round (contract 8, PDK-590).
		CloneSuspected: known && dev.headers.Seq < expected-1, DeliveredCommands: delivered,
		ClockOffsetS:     received.Unix() - dev.headers.Timestamp,
		FleetDeviceToken: boundedFleetDeviceToken(req.FleetDeviceToken), FleetEnrollmentResetAt: boundedResetAt(req.FleetEnrollmentResetAt, received),
		SecretsPublicKey: g.boundedSecretsKey(r.Context(), dev.id, req.SecretsPublicKey),
	}
	body, err := json.Marshal(hb)
	if err != nil {
		fail(err)
		return
	}
	if err := g.publish(r.Context(), mq.ExchangeIngest, mq.Message{
		RoutingKey: mq.IngestRoutingKey(mq.IngestHeartbeat, dev.key.OrganizationID),
		MessageID:  uuid.Must(uuid.NewV7()).String(), Body: body,
	}); err != nil {
		fail(err)
		return
	}
	if err := r.Context().Err(); err != nil {
		fail(err) // the device gave up while the publish was in flight; the number must not count as delivered
		return
	}
	g.markDelivered(r, dev.id, seq)
	writeJSON(w, http.StatusOK, out)
}

// markDelivered records seq as delivered right before the response. A failure is logged only (fail safe): a lower
// sd: can only suppress a clone flag, never raise one, and the next successful check-in repairs it.
func (g *gateway) markDelivered(r *http.Request, device uuid.UUID, seq int64) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), releaseTimeout)
	defer cancel()
	if err := g.d.Cache.MarkDelivered(ctx, device, seq); err != nil {
		slog.WarnContext(ctx, "recording the delivered sequence number failed", "device_id", device, "seq", seq, "error", err)
	}
}

// releaseTimeout bounds taking back or recording a sequence number; it runs detached from the request, whose failure is often the
// device giving up (a cancelled context).
const releaseTimeout = 5 * time.Second

// releaseSeq takes back the sequence number of a failed check-in. A failure to do so is logged only: the device is
// then one further behind, as before.
func (g *gateway) releaseSeq(r *http.Request, device uuid.UUID, seq int64) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), releaseTimeout)
	defer cancel()
	if _, err := g.d.Cache.ReleaseSeq(ctx, device, seq); err != nil {
		slog.WarnContext(ctx, "taking back the sequence number of a failed check-in failed", "device_id", device, "seq", seq, "error", err)
	}
}

// safetyCommand reports whether an envelope is a revocation token or a delete_self_lock command, the commands an agent
// outside the support window still receives. It reads the unverified payload type: the envelopes in the cache are the
// server's own, and the device verifies every signature anyway.
func safetyCommand(envelope []byte) bool {
	if revocation.IsRevocation(envelope) {
		return true
	}
	env, payload, err := dsse.Decode(envelope)
	if err != nil || env.PayloadType != command.PayloadType {
		return false
	}
	var c struct {
		Type string `json:"type"`
	}
	return json.Unmarshal(payload, &c) == nil && c.Type == command.TypeDeleteSelfLock
}

// commandType is the type of a command envelope, "" for anything else; like safetyCommand it reads the unverified
// payload of the server's own envelope.
func commandType(envelope []byte) string {
	env, payload, err := dsse.Decode(envelope)
	if err != nil || env.PayloadType != command.PayloadType {
		return ""
	}
	var c struct {
		Type string `json:"type"`
	}
	if json.Unmarshal(payload, &c) != nil {
		return ""
	}
	return c.Type
}

// leavingCommand reports whether an envelope is one of the commands a device of a deleted organization receives: the
// disarm of its dead man's switch and the uninstall (plan M17 decision 15, amendment n).
func leavingCommand(envelope []byte) bool {
	t := commandType(envelope)
	return t == command.TypeUninstall || t == command.TypeDeleteSelfLock
}

// cmpBool compares two booleans with false before true.
func cmpBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	}
	return -1
}

// maxCommands bounds the commands of one check-in response; the rest follow with the next check-ins.
const maxCommands = 20

// commands returns the device's unexpired command envelopes in ID order (oldest first, UUIDv7) and their IDs; a non-nil
// keep limits them to the envelopes it accepts. A device that is not offboarded never gets a command whose result is
// claimed.
func (g *gateway) commands(r *http.Request, dev device, keep func(envelope []byte) bool) ([]json.RawMessage, []uuid.UUID, error) {
	cmds, err := g.d.Cache.Commands(r.Context(), dev.id, g.d.Now())
	if err != nil {
		return nil, nil, err
	}
	if keep != nil {
		maps.DeleteFunc(cmds, func(_ uuid.UUID, c devicecache.Command) bool { return !keep(c.Envelope) })
	}
	ids := slices.SortedFunc(maps.Keys(cmds), func(a, b uuid.UUID) int { return strings.Compare(a.String(), b.String()) })
	// An offboarded device retries a refused removal, so it gets its claimed commands again (plan M17 amendment v).
	if dev.key.Status != devicecache.KeyOffboarded {
		if ids, err = g.unclaimed(r.Context(), ids); err != nil {
			return nil, nil, err
		}
	}
	ids = ids[:min(len(ids), maxCommands)]
	out := make([]json.RawMessage, len(ids))
	for i, id := range ids {
		out[i] = cmds[id].Envelope
	}
	return out, ids, nil
}

// unclaimed drops the IDs whose result is claimed, until maxCommands are left. The worker deletes a command from cmd:
// only after it recorded the result, and a device that forgot the command ID would run it again in that lag, an
// uninstall too after its request ended (plan M17 amendment y decision 2). The IDs are looked up maxCommands at a time,
// so a claimed command never takes a slot and an unclaimed check-in costs one round trip.
func (g *gateway) unclaimed(ctx context.Context, ids []uuid.UUID) ([]uuid.UUID, error) {
	out := make([]uuid.UUID, 0, min(len(ids), maxCommands))
	for start := 0; start < len(ids) && len(out) < maxCommands; start += maxCommands {
		batch := ids[start:min(start+maxCommands, len(ids))]
		claimed, err := g.d.Cache.Claimed(ctx, batch)
		if err != nil {
			return nil, err
		}
		for _, id := range batch {
			if !claimed[id] {
				out = append(out, id)
			}
		}
	}
	return out, nil
}

// commandResult accepts the result of a command that is pending for the device (plan M4a decision 3). It is
// idempotent: the same status again is accepted, another status is a conflict. The result is published before it
// is claimed in Valkey, so a failed publish is retried by the device and never lost.
func (g *gateway) commandResult(w http.ResponseWriter, r *http.Request) {
	dev, err := g.authenticateLeaving(w, r, maxBody)
	if err != nil {
		g.fail(w, r, err)
		return
	}
	id, err := uuid.Parse(r.PathValue("command_id"))
	if err != nil {
		g.fail(w, r, errNotFound)
		return
	}
	var req protocol.CommandResult
	if err := decodeJSON(dev.body, &req); err != nil {
		g.fail(w, r, err)
		return
	}
	if err := validateResult(req); err != nil {
		g.fail(w, r, err)
		return
	}
	if dev.key.Status == devicecache.KeyOffboarded {
		g.offboardedResult(w, r, dev, id, req)
		return
	}
	ctx := r.Context()
	owner, status, known, err := g.d.Cache.Result(ctx, id)
	if err != nil {
		g.fail(w, r, err)
		return
	}
	if !known {
		pending, err := g.d.Cache.HasCommand(ctx, dev.id, id)
		if err != nil {
			g.fail(w, r, err)
			return
		}
		if !pending {
			g.fail(w, r, errNotFound.with("no pending command with this ID"))
			return
		}
		body, err := json.Marshal(ingest.CommandResult{
			DeviceID: dev.id, OrganizationID: dev.key.OrganizationID, CommandID: id, Status: req.Status, Result: req.Result,
			ReceivedAt: g.d.Now().UTC(),
		})
		if err != nil {
			g.fail(w, r, err)
			return
		}
		if err := g.publish(ctx, mq.ExchangeIngest, mq.Message{
			RoutingKey: mq.IngestRoutingKey(mq.IngestCommandResult, dev.key.OrganizationID),
			MessageID:  id.String() + ":" + req.Status, Body: body,
		}); err != nil {
			g.fail(w, r, err)
			return
		}
		if owner, status, err = g.d.Cache.ClaimResult(ctx, dev.id, id, req.Status); err != nil {
			g.fail(w, r, err)
			return
		}
	}
	switch {
	case owner != dev.id:
		g.fail(w, r, errNotFound.with("no pending command with this ID"))
	case status != req.Status:
		g.fail(w, r, errConflict.with("the command already has the result "+status))
	default:
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusAccepted)
	}
}

// offboardedResult accepts the result of the uninstall or the disarm a device of a deleted organization holds, and
// refuses every other command with 401 identity_revoked (plan M17 decision 15, amendments m point 3.2 and n point 3).
// The agent starts its removal only after the server accepted the uninstall's result, so it must be answered 2xx; a
// succeeded result is claimed for idempotency, a failed one is only counted and logged so the agent can retry the
// command (amendment y decisions 3 and 5); neither is published, because nothing of the organization is recorded any
// more (its removal report is, through agent.uninstalled).
func (g *gateway) offboardedResult(w http.ResponseWriter, r *http.Request, dev device, id uuid.UUID, req protocol.CommandResult) {
	cmd, pending, err := g.d.Cache.PendingCommand(r.Context(), dev.id, id)
	if err != nil {
		g.fail(w, r, err)
		return
	}
	if !pending || !leavingCommand(cmd.Envelope) {
		g.fail(w, r, errIdentityRevoked.with("the device identity is not active"))
		return
	}
	owner, status, claimed, err := g.d.Cache.Result(r.Context(), id)
	switch {
	case err != nil:
		g.fail(w, r, err)
		return
	case !claimed && req.Status == protocol.CommandFailed:
		// Not claimed, so the agent's retry may still report succeeded later (plan M17 amendment y decision 3).
		typ, reason := commandType(cmd.Envelope), offboardedFailureReason(req.Result)
		metricOffboardedFailures.WithLabelValues(typ, reason).Inc()
		slog.WarnContext(r.Context(), "a device of a deleted organization reported a failed command",
			"device_id", dev.id, "command_id", id, "type", typ, "reason", reason)
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusAccepted)
		return
	case !claimed:
		if owner, status, err = g.d.Cache.ClaimResult(r.Context(), dev.id, id, req.Status); err != nil {
			g.fail(w, r, err)
			return
		}
	}
	switch {
	case owner != dev.id:
		g.fail(w, r, errIdentityRevoked.with("the device identity is not active"))
	case status != req.Status:
		g.fail(w, r, errConflict.with("the command already has the result "+status))
	default:
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusAccepted)
	}
}

// offboardedFailureReason returns the reason of a failed leaving command's result for the metric label: one of the
// known reasons, otherwise "other", so the device's free text never becomes a label (plan M17 amendment y decision 5).
func offboardedFailureReason(result json.RawMessage) string {
	var r struct {
		Reason string `json:"reason"`
	}
	_ = json.Unmarshal(result, &r)
	switch r.Reason {
	case "revocation_pending", "conversion_pending", "helper_failed", "invalid_params", "remove_failed":
		return r.Reason
	}
	return "other"
}

// validateResult checks the status and that the result is a JSON object of at most protocol.MaxCommandResult bytes.
func validateResult(req protocol.CommandResult) error {
	if req.Status != protocol.CommandSucceeded && req.Status != protocol.CommandFailed {
		return errInvalidRequest.with("status must be succeeded or failed")
	}
	if len(req.Result) == 0 {
		return nil
	}
	var obj map[string]json.RawMessage
	if len(req.Result) > protocol.MaxCommandResult || json.Unmarshal(req.Result, &obj) != nil || obj == nil {
		return errInvalidRequest.with("result must be a JSON object of at most 4 KiB")
	}
	return nil
}

// agentUpdate offers the release of the current rollout to an eligible device (plan M2b decision 21): its rollout
// bucket is inside the current wave, it reports another agent version and there is an artifact for its arch. A device
// an administrator asked to update now (plan M8d decision 27) is offered the release outside its wave, marked
// requested. A device that already runs the release gets it marked requested while its request is open, so that it
// may upgrade paddock-supervisor and fleetd under the manual policy (review finding 5); the agent never stages its
// own version. The request is read only for a device that does not run a newer agent, so devices ahead of the offer
// cost no second Valkey round trip. anyWave offers the release outside the device's wave without marking it requested
// (an agent outside the support window, plan M16 decision 4a).
func (g *gateway) agentUpdate(r *http.Request, dev device, req protocol.CheckinRequest, anyWave bool) (*protocol.AgentUpdate, error) {
	if g.d.Artifacts == nil || req.Arch == "" {
		return nil, nil
	}
	offer, ok, err := g.d.Cache.Offer(r.Context())
	if err != nil || !ok {
		return nil, err
	}
	current := req.AgentVersion == offer.Version
	if !offer.Newer(req.AgentVersion) && !current {
		return nil, nil
	}
	version, at, requested, err := g.d.Cache.UpdateRequest(r.Context(), dev.id)
	if err != nil {
		return nil, err
	}
	requested = requested && version == offer.Version
	var art agentrelease.Artifact
	if current {
		art, ok = offer.Artifacts[req.Arch]
		ok = ok && requested && offer.Status != agentrelease.RolloutHalted
	} else {
		art, ok = offer.For(dev.id, req.Arch, req.AgentVersion, requested || anyWave)
	}
	if !ok {
		return nil, nil
	}
	url, err := g.d.Artifacts.PresignGet(r.Context(), art.ObjectKey, ArtifactURLTTL)
	if err != nil {
		return nil, err
	}
	out := &protocol.AgentUpdate{Version: offer.Version, URL: url, SHA256: art.SHA256, Size: art.Size, Minisig: art.Minisig}
	if requested {
		out.Requested, out.RequestedAt = true, &at
	}
	return out, nil
}

func (g *gateway) bundleRef(r *http.Request, dev device, applied int64) (*protocol.BundleRef, error) {
	p, ok, err := g.d.Cache.BundlePointer(r.Context(), dev.id)
	if err != nil || !ok || p.Version <= applied {
		return nil, err
	}
	url, err := g.d.Presigner.PresignGet(r.Context(), p.ObjectKey, BundleURLTTL)
	if err != nil {
		return nil, err
	}
	return &protocol.BundleRef{Version: p.Version, SHA256: p.SHA256, URL: url}, nil
}

// events accepts a batch of at most 500 events (plan M2a decision 14). An event of a type outside the closed set, from a
// newer agent, is forwarded without its data so that the worker claims its number and records it once; the rest of the
// batch is accepted (PDK-995).
func (g *gateway) events(w http.ResponseWriter, r *http.Request) {
	dev, err := g.authenticateLeaving(w, r, maxEventsBody)
	if err != nil {
		g.fail(w, r, err)
		return
	}
	var req protocol.EventsRequest
	if err := decodeJSON(dev.body, &req); err != nil {
		g.fail(w, r, err)
		return
	}
	if len(req.Events) == 0 || len(req.Events) > protocol.MaxEventsPerBatch {
		g.fail(w, r, errInvalidRequest.with("a batch has 1 to 500 events"))
		return
	}
	for i, ev := range req.Events {
		if !slices.Contains(protocol.EventTypes, ev.Type) {
			req.Events[i].Data = nil
		}
		if ev.EventSeq < 0 || ev.OccurredAt.IsZero() {
			g.fail(w, r, errInvalidRequest.with("every event needs event_seq ≥ 0 and occurred_at"))
			return
		}
	}
	// A device of a deleted organization may report its removal and nothing else; another batch is answered 200 and
	// dropped, so the agent does not resend it forever (plan M17 decision 15).
	if dev.key.Status == devicecache.KeyOffboarded &&
		(len(req.Events) != 1 || req.Events[0].Type != protocol.EventAgentUninstalled) {
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		return
	}
	body, err := json.Marshal(ingest.Events{
		DeviceID: dev.id, OrganizationID: dev.key.OrganizationID, ReceivedAt: g.d.Now().UTC(), Events: req.Events,
	})
	if err != nil {
		g.fail(w, r, err)
		return
	}
	if err := g.publish(r.Context(), mq.ExchangeIngest, mq.Message{
		RoutingKey: mq.IngestRoutingKey(mq.IngestEvent, dev.key.OrganizationID),
		MessageID:  uuid.Must(uuid.NewV7()).String(), Body: body,
	}); err != nil {
		g.fail(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusAccepted)
}

// boundedSchemaVersions keeps at most 16 plausible schema versions (1–1000) of a check-in; anything else a device
// sends is dropped.
// boundedArch keeps a known architecture only; anything else is stored as unknown ("").
func boundedArch(arch string) string {
	if arch == protocol.ArchAMD64 || arch == protocol.ArchARM64 {
		return arch
	}
	return ""
}

// boundedOSRelease keeps the id and version_id of a check-in when both are plain identifiers; anything else is dropped
// so that the check-in still succeeds and the stored value stays (PDK-695).
func boundedOSRelease(in map[string]string) map[string]string {
	id, versionID, ok := domaindevice.ReportedOSRelease(in)
	if !ok {
		return nil
	}
	return map[string]string{"id": id, "version_id": versionID}
}

func boundedSchemaVersions(in []int) []int {
	out := []int{}
	for _, v := range in {
		if v >= 1 && v <= 1000 && len(out) < 16 && !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out
}

// boundedFleetDeviceToken keeps a device token of the documented format only; anything else is dropped so that the
// check-in still succeeds (ADR 0057).
func boundedFleetDeviceToken(token string) string {
	if protocol.ValidFleetDeviceToken(token) {
		return token
	}
	return ""
}

// boundedSecretsKey decodes a reported encryption key that is the standard base64 of secretbox.KeySize bytes; anything
// else is dropped so that the check-in still succeeds, and logged with its length only, never the value (plan M22
// decision 16).
func (g *gateway) boundedSecretsKey(ctx context.Context, device uuid.UUID, key string) []byte {
	if key == "" {
		return nil
	}
	b, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(b) != secretbox.KeySize {
		slog.WarnContext(ctx, "ignoring a malformed device encryption key", "device_id", device, "length", len(key))
		return nil
	}
	return b
}

// boundedResetAt keeps an announced enrollment reset no later than 5 minutes after the receive time and no older than
// 24 hours, the agent's announcement window (ADR 0057, H14); anything else is dropped so that the check-in still
// succeeds.
func boundedResetAt(at *time.Time, received time.Time) *time.Time {
	if at == nil || at.After(received.Add(5*time.Minute)) || at.Before(received.Add(-24*time.Hour)) {
		return nil
	}
	v := at.UTC()
	return &v
}

// logLadderProblem logs a ladder problem at most once a minute per process, without ticket content: every check-in of
// every device would otherwise log the same cause.
func (g *gateway) logLadderProblem(ctx context.Context, problem devicecache.LadderProblem) {
	now := g.d.Now().UnixNano()
	last := g.ladderLogged.Load()
	if last != 0 && now-last < int64(time.Minute) {
		return
	}
	if g.ladderLogged.CompareAndSwap(last, now) {
		slog.WarnContext(ctx, "pre-signed time ticket unusable; serving the regular ticket", "reason", string(problem))
	}
}
