package app

import (
	"context"
	"fmt"
	"log/slog"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/pkg/protocol"
	"github.com/phischl/paddock-mdm/server/internal/adapters/postgres/pgstore"
	"github.com/phischl/paddock-mdm/server/internal/domain/audit"
	"github.com/phischl/paddock-mdm/server/internal/domain/network"
	"github.com/phischl/paddock-mdm/server/internal/domain/statechange"
	"github.com/phischl/paddock-mdm/server/internal/platform/db"
	"github.com/phischl/paddock-mdm/server/internal/principal"
	"github.com/phischl/paddock-mdm/server/internal/problem"
)

// Specs of the WireGuard peer actions (plan M22 decisions 51 and 54). The export is open to every organization role,
// API tokens included, so a gateway can fetch it with an org_auditor token; the actions need an organization
// administrator with a fresh step-up. None of them enters the change-request registry (decision 57).
var (
	SpecNetworkPeersExport        = ActionSpec{Code: audit.CodeNetworkProfilePeersExported, AllowedRoles: RolesRead}
	SpecNetworkPeerRevoke         = ActionSpec{Code: audit.CodeNetworkProfilePeerRevoked, AllowedRoles: RolesAdmin, RequiresStepUp: true}
	SpecNetworkPeerReinstate      = ActionSpec{Code: audit.CodeNetworkProfilePeerReinstated, AllowedRoles: RolesAdmin, RequiresStepUp: true}
	SpecNetworkPeerKeyRotation    = ActionSpec{Code: audit.CodeNetworkProfileKeyRotationRequested, AllowedRoles: RolesAdmin, RequiresStepUp: true}
	SpecNetworkProfileKeyRotation = ActionSpec{Code: audit.CodeNetworkProfileKeyRotationRequested, AllowedRoles: RolesAdmin, RequiresStepUp: true}
	SpecDeviceVPNReinstate        = ActionSpec{Code: audit.CodeDeviceVPNReinstated, AllowedRoles: RolesAdmin, RequiresStepUp: true}
)

// MaxReportedWireGuardKeys bounds the keys one check-in can make the worker weigh; a device reports one per profile it
// received.
const MaxReportedWireGuardKeys = 64

// Bounds of an administrator's revocation reason (decision 54).
const (
	minPeerRevokeReason = 1
	maxPeerRevokeReason = 500
)

// NetworkPeers are the use cases of the WireGuard peers (plan M22 §3.5a, ADR 0066): the keys devices report, the list
// the gateway fetches, and the administrator's revocation and rotation. The server stores public keys only.
type NetworkPeers struct {
	runner *ActionRunner
	org    *db.OrgPool
	// afterPlan runs between the first decision on a reported key and the action that records it (tests make the peer
	// row change in between); nil in production.
	afterPlan func(ctx context.Context) error
}

// NewNetworkPeers creates the use cases.
func NewNetworkPeers(runner *ActionRunner, org *db.OrgPool) *NetworkPeers {
	return &NetworkPeers{runner: runner, org: org}
}

// keyStep is what decision 50 does with one reported key: the audit code it records (none: nothing changes) and the
// write that goes with it.
type keyStep struct {
	code  audit.Code
	apply func(ctx context.Context, q *pgstore.Queries, rec Recorder) error
}

// RecordKeys weighs the WireGuard keys of a check-in (health.network.wireguard, decision 50) for a device of the
// organization in ctx; the caller's context carries the system principal of the worker. Each key is decided on its own,
// in its own transaction, by the first of the seven rules of decision 50 that matches.
func (n *NetworkPeers) RecordKeys(ctx context.Context, deviceID uuid.UUID, keys []protocol.WireGuardKey) error {
	if len(keys) > MaxReportedWireGuardKeys {
		keys = keys[:MaxReportedWireGuardKeys]
	}
	for _, k := range keys {
		profile, err := uuid.Parse(k.ProfileID)
		if err != nil {
			continue
		}
		if err := n.recordKey(ctx, deviceID, profile, k); err != nil {
			return fmt.Errorf("record WireGuard key of profile %s: %w", profile, err)
		}
	}
	return nil
}

// maxKeyDecisions bounds how often recordKey decides one key: each further round follows a concurrent change of the
// peer row, so a few rounds are enough; past them the error makes the worker deliver the check-in again.
const maxKeyDecisions = 3

// recordKey decides the key once to learn its audit code and again, under the profile's pool lock, inside the action
// that records it. A concurrent check-in or administrator that changed the row in between makes the second decision
// differ; then nothing is written and the key is decided anew (PDK-1463): a device reports a key once (decision 32),
// so a key dropped here would wait for the daily repeat.
func (n *NetworkPeers) recordKey(ctx context.Context, deviceID, profile uuid.UUID, k protocol.WireGuardKey) error {
	for range maxKeyDecisions {
		raced, err := n.recordKeyOnce(ctx, deviceID, profile, k)
		if err != nil || !raced {
			return err
		}
	}
	return fmt.Errorf("the peer row of device %s changed %d times while its key was recorded", deviceID, maxKeyDecisions)
}

// recordKeyOnce is one round of recordKey; raced reports that the row changed between the two decisions and nothing
// was written.
func (n *NetworkPeers) recordKeyOnce(ctx context.Context, deviceID, profile uuid.UUID, k protocol.WireGuardKey) (raced bool, err error) {
	var planned keyStep
	if err := n.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		var err error
		planned, err = planKey(ctx, q, deviceID, profile, k)
		return err
	}); err != nil || planned.code == "" {
		return false, err
	}
	if n.afterPlan != nil {
		if err := n.afterPlan(ctx); err != nil {
			return false, err
		}
	}
	spec := ActionSpec{Code: planned.code, Actor: &audit.Actor{Type: audit.ActorDevice, ID: deviceID.String()}}
	if planned.code == audit.CodeNetworkProfilePeerAdded {
		spec.Target = &audit.Target{Type: "network_profile", ID: profile.String()}
	} else {
		spec.Target = &audit.Target{Type: "device", ID: deviceID.String()}
	}
	_, err = n.runner.RecordOnceOrChange(ctx, spec, func(ctx context.Context, q *pgstore.Queries, rec Recorder) (bool, error) {
		step, err := planKey(ctx, q, deviceID, profile, k)
		if err != nil {
			return false, err
		}
		if step.code != planned.code {
			raced = true
			return false, nil
		}
		return true, step.apply(ctx, q, rec)
	})
	return raced && err == nil, err
}

// planKey applies the rules of decision 50 to one reported key. It takes the profile's pool lock and the row lock
// before it reads anything, so that inside an action its decision holds until the transaction ends.
func planKey(ctx context.Context, q *pgstore.Queries, deviceID, profileID uuid.UUID, k protocol.WireGuardKey) (keyStep, error) {
	none := keyStep{}
	if err := q.LockWireGuardPool(ctx, profileID); err != nil {
		return none, err
	}
	row, err := q.GetWireGuardPeerForUpdate(ctx, pgstore.GetWireGuardPeerForUpdateParams{ProfileID: profileID, DeviceID: deviceID})
	noRow := db.IsNoRows(err)
	if err != nil && !noRow {
		return none, err
	}
	// Rule 1 is read after the row lock, so a revoke that committed while this check-in waited for the row is seen.
	received, err := q.ListWireGuardProfilesForDevice(ctx, []uuid.UUID{deviceID})
	if err != nil {
		return none, err
	}
	name, inAudience := "", false
	for _, r := range received {
		if r.ProfileID == profileID {
			name, inAudience = r.Name, true
		}
	}
	if !inAudience {
		return none, nil // rule 1: outside the audience, revoked, or blocked by a Lock or Destroy (decision 58)
	}
	raw, ok := network.KeyBytes(k.PublicKey)
	if !ok {
		slog.WarnContext(ctx, "ignoring a WireGuard key that is not 32 bytes of standard base64", "device_id", deviceID,
			"profile_id", profileID)
		return none, nil
	}
	sum, fingerprint := network.KeySHA256(raw), network.KeyFingerprint(raw)
	if noRow {
		return planFirstKey(ctx, q, deviceID, profileID, name, k, sum, fingerprint)
	}
	inUse, err := q.WireGuardKeyInUse(ctx, pgstore.WireGuardKeyInUseParams{ProfileID: profileID, DeviceID: deviceID, PublicKey: k.PublicKey})
	if err != nil {
		return none, err
	}
	d := network.Decide(network.Peer{PublicKey: row.PublicKey, KeyEpoch: row.KeyEpoch, RotationRequested: row.RotationRequestedAt != nil,
		RetiredPublicKeys: row.RetiredPublicKeys, KeyOfAnotherDevice: inUse}, k.PublicKey, k.KeyEpoch)
	switch d.Verdict {
	case network.Reject:
		if row.RejectedKeySha256 != nil && *row.RejectedKeySha256 == sum {
			return none, nil
		}
		return rejectStep(profileID, name, d.Reason, fingerprint, func(ctx context.Context, q *pgstore.Queries) error {
			return q.SetWireGuardPeerRejectedKey(ctx, pgstore.SetWireGuardPeerRejectedKeyParams{RejectedKeySha256: &sum,
				ProfileID: profileID, DeviceID: deviceID})
		}), nil
	case network.Store:
		return keyStep{code: audit.CodeDeviceWireGuardKeyChanged, apply: func(ctx context.Context, q *pgstore.Queries, rec Recorder) error {
			if _, err := q.StoreWireGuardPeerKey(ctx, pgstore.StoreWireGuardPeerKeyParams{PublicKey: &k.PublicKey,
				ProfileID: profileID, DeviceID: deviceID}); err != nil {
				return err
			}
			rec.SetParam("profile_id", profileID.String())
			rec.SetParam("profile", name)
			rec.SetParam("cause", d.Cause)
			rec.SetParam("key_epoch", k.KeyEpoch)
			rec.SetParam("key_fingerprint", fingerprint)
			if row.PublicKey != nil {
				rec.SetParam("previous_fingerprint", network.FingerprintOf(*row.PublicKey))
			}
			rec.StateChanged(statechange.ScopeDevice, deviceID)
			return nil
		}}, nil
	default:
		return none, nil // rule 4: the row holds the key at its epoch
	}
}

// planFirstKey is rule 3 of decision 50: the first key of a device for a profile gets the lowest free address. A key
// another row of the profile holds is rejected (key_in_use); the row is still created without a key, so that the
// rejection is recorded once and the device's own key finds its address.
func planFirstKey(ctx context.Context, q *pgstore.Queries, deviceID, profileID uuid.UUID, name string, k protocol.WireGuardKey,
	sum, fingerprint string) (keyStep, error) {
	if k.KeyEpoch != 1 {
		slog.WarnContext(ctx, "ignoring a first WireGuard key of an epoch other than 1", "device_id", deviceID,
			"profile_id", profileID, "key_epoch", k.KeyEpoch)
		return keyStep{}, nil
	}
	profile, err := q.GetNetworkWireGuardProfile(ctx, profileID)
	if err != nil {
		return keyStep{}, err
	}
	used, err := q.ListWireGuardPeerAddresses(ctx, profileID)
	if err != nil {
		return keyStep{}, err
	}
	address, ok := network.FreeAddress(profile.AddressPool, used)
	if !ok {
		return keyStep{}, nil // the compiler reports the exhausted pool (decision 29)
	}
	inUse, err := q.WireGuardKeyInUse(ctx, pgstore.WireGuardKeyInUseParams{ProfileID: profileID, DeviceID: deviceID, PublicKey: k.PublicKey})
	if err != nil {
		return keyStep{}, err
	}
	insert := func(ctx context.Context, q *pgstore.Queries, key, rejected *string) error {
		_, err := q.InsertWireGuardPeer(ctx, pgstore.InsertWireGuardPeerParams{ProfileID: profileID, DeviceID: deviceID,
			OrganizationID: profile.OrganizationID, Address: address, PublicKey: key, RejectedKeySha256: rejected})
		return err
	}
	if inUse {
		return rejectStep(profileID, name, network.RejectKeyInUse, fingerprint, func(ctx context.Context, q *pgstore.Queries) error {
			return insert(ctx, q, nil, &sum)
		}), nil
	}
	return keyStep{code: audit.CodeNetworkProfilePeerAdded, apply: func(ctx context.Context, q *pgstore.Queries, rec Recorder) error {
		if err := insert(ctx, q, &k.PublicKey, nil); err != nil {
			return err
		}
		rec.SetTarget(audit.Target{Type: "network_profile", ID: profileID.String(), Display: name})
		rec.SetParam("name", name)
		rec.SetParam("device_id", deviceID.String())
		rec.SetParam("address", address.String())
		rec.SetParam("key_fingerprint", fingerprint)
		rec.StateChanged(statechange.ScopeDevice, deviceID)
		return nil
	}}, nil
}

// rejectStep records device.wireguard_key_rejected with write, which stores the rejected key's hash on the row so that
// the same key is not recorded again (decision 50).
func rejectStep(profileID uuid.UUID, name, reason, fingerprint string,
	write func(ctx context.Context, q *pgstore.Queries) error) keyStep {
	return keyStep{code: audit.CodeDeviceWireGuardKeyRejected, apply: func(ctx context.Context, q *pgstore.Queries, rec Recorder) error {
		if err := write(ctx, q); err != nil {
			return err
		}
		rec.SetParam("profile_id", profileID.String())
		rec.SetParam("profile", name)
		rec.SetParam("reason", reason)
		rec.SetParam("key_fingerprint", fingerprint)
		return nil
	}}
}

// RenewVPNKeys applies the immediate rotation of decision 54 to every WireGuard peer row of a device that is not
// revoked (decision 55; the plan's NetworkPeers.RenewForDevice): the hand-over, the release from quarantine and
// ReinstateDevice call it inside their action, so the device returns to the gateway only with a key created after it.
// It records no event of its own and returns the number of rows renewed.
func RenewVPNKeys(ctx context.Context, q *pgstore.Queries, deviceID uuid.UUID) (int64, error) {
	return q.RenewWireGuardPeersOfDevice(ctx, deviceID)
}

// PeersExport is the list for the gateway (decision 51): the body, its ETag, and whether the caller already holds it.
type PeersExport struct {
	Body        []byte
	ETag        string
	NotModified bool
}

// Export returns the list for the gateway of a WireGuard profile. A request whose If-None-Match names the current
// ETag is answered without a body, without an audit event and without any write; every other one is recorded as
// network_profile.peers_exported and marks the profile's list as exported.
func (n *NetworkPeers) Export(ctx context.Context, profileID uuid.UUID, ifNoneMatch string) (PeersExport, error) {
	var out PeersExport
	if _, err := RequireOrg(ctx, RolesRead); err != nil {
		return out, err
	}
	if ifNoneMatch != "" {
		err := n.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
			prof, err := q.GetNetworkWireGuardProfile(ctx, profileID)
			if err != nil {
				return notFound(err)
			}
			out.Body, out.ETag, _, err = effectivePeers(ctx, q, prof)
			return err
		})
		if err != nil {
			return out, err
		}
		if network.ETagMatches(ifNoneMatch, out.ETag) {
			return PeersExport{ETag: out.ETag, NotModified: true}, nil
		}
	}
	spec := SpecNetworkPeersExport
	spec.Target = &audit.Target{Type: "network_profile", ID: profileID.String()}
	err := n.runner.RunTx(ctx, ScopeOrg, spec, func(ctx context.Context, q *pgstore.Queries, rec Recorder) error {
		prof, err := q.GetNetworkWireGuardProfile(ctx, profileID)
		if err != nil {
			return notFound(err)
		}
		rec.SetTarget(audit.Target{Type: "network_profile", ID: profileID.String(), Display: prof.Name})
		rec.SetParam("name", prof.Name)
		var peers int
		out.Body, out.ETag, peers, err = effectivePeers(ctx, q, prof)
		if err != nil {
			return err
		}
		rec.SetParam("etag", out.ETag[:12])
		rec.SetParam("peers", peers)
		return q.SetWireGuardProfileExported(ctx, pgstore.SetWireGuardProfileExportedParams{ExportedEtag: &out.ETag, ID: profileID})
	})
	return out, err
}

// effectivePeers renders the current list for the gateway of a profile with its ETag and number of peers.
func effectivePeers(ctx context.Context, q *pgstore.Queries, prof pgstore.NetworkWireguardProfile) ([]byte, string, int, error) {
	rows, err := q.ListEffectiveWireGuardPeers(ctx, prof.ID)
	if err != nil {
		return nil, "", 0, err
	}
	peers := make([]network.ExportPeer, len(rows))
	for i, r := range rows {
		peers[i] = network.ExportPeer{DeviceID: r.DeviceID, Hostname: r.Hostname, Address: r.Address, PublicKey: r.PublicKey}
	}
	body := network.ExportBody(prof.Name, prof.ID, peers)
	return body, network.ETag(body), len(peers), nil
}

// WireGuardDetail is a WireGuard profile with the state of its list for the gateway (decision 53).
type WireGuardDetail struct {
	Profile   pgstore.NetworkWireguardProfile
	PeersETag string
}

// GatewayCurrent reports whether the gateway fetched the current list: the exported ETag equals the current one.
func (d WireGuardDetail) GatewayCurrent() bool {
	return d.Profile.ExportedEtag != nil && *d.Profile.ExportedEtag == d.PeersETag
}

// GetWireGuardDetail returns one WireGuard profile with the ETag of its current list for the gateway.
func (n *NetworkPeers) GetWireGuardDetail(ctx context.Context, id uuid.UUID) (WireGuardDetail, error) {
	var out WireGuardDetail
	if _, err := RequireOrg(ctx, RolesRead); err != nil {
		return out, err
	}
	err := n.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		prof, err := q.GetNetworkWireGuardProfile(ctx, id)
		if err != nil {
			return notFound(err)
		}
		_, etag, _, err := effectivePeers(ctx, q, prof)
		out = WireGuardDetail{Profile: prof, PeersETag: etag}
		return err
	})
	return out, err
}

// PeerQuery selects a page of a profile's peers (decision 52).
type PeerQuery struct {
	Page     ListPage
	Statuses []string
}

// ListPeers returns one page of the peers of a WireGuard profile for every organization role; q matches the hostname.
func (n *NetworkPeers) ListPeers(ctx context.Context, profileID uuid.UUID, query PeerQuery) (Listed[pgstore.ListWireGuardPeersRow], error) {
	var out Listed[pgstore.ListWireGuardPeersRow]
	if _, err := RequireOrg(ctx, RolesRead); err != nil {
		return out, err
	}
	var statuses []string
	if len(query.Statuses) > 0 {
		statuses = query.Statuses
	}
	err := n.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		if _, err := q.GetNetworkWireGuardProfile(ctx, profileID); err != nil {
			return notFound(err)
		}
		c, err := q.CountWireGuardPeers(ctx, pgstore.CountWireGuardPeersParams{ProfileID: profileID, QPattern: query.Page.QPattern,
			Statuses: statuses, CountLimit: countLimit})
		if err != nil {
			return fmt.Errorf("count WireGuard peers: %w", err)
		}
		out.Count = int(c)
		out.Items, err = q.ListWireGuardPeers(ctx, pgstore.ListWireGuardPeersParams{ProfileID: profileID, QPattern: query.Page.QPattern,
			Statuses: statuses, Sort: query.Page.Sort, SkipRows: query.Page.Offset, MaxRows: query.Page.Limit})
		if err != nil {
			return fmt.Errorf("list WireGuard peers: %w", err)
		}
		return nil
	})
	return out, err
}

// RevokePeer takes a device out of a profile's list for the gateway (audited: network_profile.peer_revoked). Its key
// is retired; it returns only by reinstate, with a new key. An already revoked peer is invalid_state.
func (n *NetworkPeers) RevokePeer(ctx context.Context, profileID, deviceID uuid.UUID, reason string) (pgstore.ListWireGuardPeersRow, error) {
	spec := SpecNetworkPeerRevoke
	spec.Params = map[string]any{"device_id": deviceID.String()}
	return n.peerAction(ctx, spec, profileID, deviceID, func(ctx context.Context, q *pgstore.Queries, rec Recorder, row pgstore.NetworkWireguardPeer,
		_ pgstore.ListWireGuardPeersRow) error {
		if l := utf8.RuneCountInString(reason); l < minPeerRevokeReason || l > maxPeerRevokeReason {
			return problem.InvalidRequestUnprocessed.WithDetail(fmt.Sprintf("reason must be %d to %d characters",
				minPeerRevokeReason, maxPeerRevokeReason))
		}
		if row.AdminRevokedAt != nil {
			return problem.InvalidState.WithDetail("the peer is revoked already")
		}
		rec.SetParam("reason", reason)
		if row.PublicKey != nil {
			rec.SetParam("key_fingerprint", network.FingerprintOf(*row.PublicKey))
		}
		p, _ := principal.From(ctx)
		return q.RevokeWireGuardPeer(ctx, pgstore.RevokeWireGuardPeerParams{AdminRevokedBy: nullBy(p.ID), AdminRevokedReason: &reason,
			ProfileID: profileID, DeviceID: deviceID})
	})
}

// ReinstatePeer ends an administrator's revocation of a peer: the device comes back with a new key of the next epoch
// (audited: network_profile.peer_reinstated). A peer that is not revoked is invalid_state. A Lock or Destroy block is
// not its business (decision 98 point 5): a peer reinstated while the device is blocked stays out as lock_requested
// until ReinstateDevice clears the device.
func (n *NetworkPeers) ReinstatePeer(ctx context.Context, profileID, deviceID uuid.UUID) (pgstore.ListWireGuardPeersRow, error) {
	spec := SpecNetworkPeerReinstate
	spec.Params = map[string]any{"device_id": deviceID.String()}
	return n.peerAction(ctx, spec, profileID, deviceID, func(ctx context.Context, q *pgstore.Queries, _ Recorder, row pgstore.NetworkWireguardPeer,
		_ pgstore.ListWireGuardPeersRow) error {
		if row.AdminRevokedAt == nil {
			return problem.InvalidState.WithDetail("the peer is not revoked")
		}
		return q.ReinstateWireGuardPeer(ctx, pgstore.ReinstateWireGuardPeerParams{ProfileID: profileID, DeviceID: deviceID})
	})
}

// DeviceVPNReinstated is the result of ReinstateDevice: the request IDs newly cleared and the peer rows that got a new
// epoch.
type DeviceVPNReinstated struct {
	Cleared int64
	Peers   int64
}

// ReinstateDevice clears the Lock and Destroy requests that block a device's VPN access, once for every WireGuard
// profile (decision 98 point 3; audited: device.vpn_reinstated). It is invalid_state while a request is under way,
// after a confirmed Destroy and when nothing blocks. Every peer row that is not revoked gets the immediate rotation of
// decision 55, so the device returns only with new keys.
func (n *NetworkPeers) ReinstateDevice(ctx context.Context, deviceID uuid.UUID) (DeviceVPNReinstated, error) {
	spec := SpecDeviceVPNReinstate
	spec.Target = &audit.Target{Type: "device", ID: deviceID.String()}
	var out DeviceVPNReinstated
	// RunTx runs over InOrg in READ COMMITTED (decision 98 point 4): the statement after LockDevice takes a new
	// snapshot and sees a request that committed while this action waited for the device lock.
	err := n.runner.RunTx(ctx, ScopeOrg, spec, func(ctx context.Context, q *pgstore.Queries, rec Recorder) error {
		// Revocations.Request records a Lock or Destroy under this row lock: a request is either committed before the
		// state is read (open, refused) or recorded after the clear committed (a new ID, which blocks).
		dev, err := q.LockDevice(ctx, deviceID)
		if err != nil {
			return notFound(err)
		}
		rec.SetTarget(audit.Target{Type: "device", ID: deviceID.String(), Display: dev.Hostname})
		state, err := q.GetDeviceVPNLockState(ctx, deviceID)
		if err != nil {
			return err
		}
		cleared := map[uuid.UUID]bool{}
		for _, id := range state.ClearedIds {
			cleared[id] = true
		}
		var added int64
		for _, id := range state.BlockingIds {
			if !cleared[id] {
				added++
			}
		}
		switch {
		case state.Open:
			return problem.InvalidState.WithDetail("a Lock or Destroy of the device is under way")
		case state.Destroyed:
			return problem.InvalidState.WithDetail("the device was destroyed; it returns only by a new enrollment")
		case added == 0:
			return problem.InvalidState.WithDetail("no Lock or Destroy blocks the device")
		}
		p, _ := principal.From(ctx)
		if err := q.UpsertDeviceVPNClearance(ctx, pgstore.UpsertDeviceVPNClearanceParams{DeviceID: deviceID,
			OrganizationID: dev.OrganizationID, ClearedRequestIds: state.BlockingIds, UpdatedBy: nullBy(p.ID)}); err != nil {
			return err
		}
		peers, err := RenewVPNKeys(ctx, q, deviceID)
		if err != nil {
			return err
		}
		out = DeviceVPNReinstated{Cleared: added, Peers: peers}
		rec.SetParam("cleared", added)
		rec.SetParam("peers", peers)
		rec.StateChanged(statechange.ScopeDevice, deviceID)
		return nil
	})
	return out, err
}

// RotatePeerKey asks the device for a new key of the next epoch (audited: network_profile.key_rotation_requested,
// scope peer). Without immediate the gateway keeps the old key until the new one arrives; with immediate the old key
// is retired at once. A revoked peer is invalid_state.
func (n *NetworkPeers) RotatePeerKey(ctx context.Context, profileID, deviceID uuid.UUID, immediate bool) (pgstore.ListWireGuardPeersRow, error) {
	spec := SpecNetworkPeerKeyRotation
	spec.Params = map[string]any{"scope": "peer", "device_id": deviceID.String(), "immediate": immediate}
	return n.peerAction(ctx, spec, profileID, deviceID, func(ctx context.Context, q *pgstore.Queries, _ Recorder, row pgstore.NetworkWireguardPeer,
		_ pgstore.ListWireGuardPeersRow) error {
		if row.AdminRevokedAt != nil {
			return problem.InvalidState.WithDetail("the peer is revoked")
		}
		return q.RotateWireGuardPeerKey(ctx, pgstore.RotateWireGuardPeerKeyParams{Immediate: immediate, ProfileID: profileID, DeviceID: deviceID})
	})
}

// RotateProfileKeys asks every device of a profile whose peer is not revoked for a new key (audited:
// network_profile.key_rotation_requested, scope profile); the gateway keeps each old key until its new one arrives.
func (n *NetworkPeers) RotateProfileKeys(ctx context.Context, profileID uuid.UUID) (int64, error) {
	spec := SpecNetworkProfileKeyRotation
	spec.Target = &audit.Target{Type: "network_profile", ID: profileID.String()}
	spec.Params = map[string]any{"scope": "profile"}
	var peers int64
	err := n.runner.RunTx(ctx, ScopeOrg, spec, func(ctx context.Context, q *pgstore.Queries, rec Recorder) error {
		prof, err := q.GetNetworkWireGuardProfile(ctx, profileID)
		if err != nil {
			return notFound(err)
		}
		rec.SetTarget(audit.Target{Type: "network_profile", ID: profileID.String(), Display: prof.Name})
		rec.SetParam("name", prof.Name)
		if peers, err = q.RotateWireGuardProfileKeys(ctx, profileID); err != nil {
			return err
		}
		rec.SetParam("peers", peers)
		stateChangedFor(rec, prof.OrganizationID, prof.DeviceGroupID)
		return nil
	})
	return peers, err
}

// peerAction runs an administrator's action on the peer row of a device in a profile: a missing profile or row is
// not_found. fn changes the row; the device is recompiled and the changed row returned.
func (n *NetworkPeers) peerAction(ctx context.Context, spec ActionSpec, profileID, deviceID uuid.UUID,
	fn func(ctx context.Context, q *pgstore.Queries, rec Recorder, row pgstore.NetworkWireguardPeer, view pgstore.ListWireGuardPeersRow) error,
) (pgstore.ListWireGuardPeersRow, error) {
	spec.Target = &audit.Target{Type: "network_profile", ID: profileID.String()}
	var out pgstore.ListWireGuardPeersRow
	err := n.runner.RunTx(ctx, ScopeOrg, spec, func(ctx context.Context, q *pgstore.Queries, rec Recorder) error {
		prof, err := q.GetNetworkWireGuardProfile(ctx, profileID)
		if err != nil {
			return notFound(err)
		}
		rec.SetTarget(audit.Target{Type: "network_profile", ID: profileID.String(), Display: prof.Name})
		rec.SetParam("name", prof.Name)
		row, err := q.GetWireGuardPeerForUpdate(ctx, pgstore.GetWireGuardPeerForUpdateParams{ProfileID: profileID, DeviceID: deviceID})
		if err != nil {
			return notFound(err)
		}
		view, err := peerView(ctx, q, profileID, deviceID)
		if err != nil {
			return err
		}
		rec.SetParam("hostname", view.Hostname)
		if err := fn(ctx, q, rec, row, view); err != nil {
			return err
		}
		rec.StateChanged(statechange.ScopeDevice, deviceID)
		out, err = peerView(ctx, q, profileID, deviceID)
		return err
	})
	return out, err
}

// peerView is the row of one peer as the peer list shows it.
func peerView(ctx context.Context, q *pgstore.Queries, profileID, deviceID uuid.UUID) (pgstore.ListWireGuardPeersRow, error) {
	rows, err := q.ListWireGuardPeers(ctx, pgstore.ListWireGuardPeersParams{ProfileID: profileID,
		DeviceID: uuid.NullUUID{UUID: deviceID, Valid: true}, Sort: "address", MaxRows: 1})
	if err != nil {
		return pgstore.ListWireGuardPeersRow{}, err
	}
	if len(rows) == 0 {
		return pgstore.ListWireGuardPeersRow{}, problem.NotFound
	}
	return rows[0], nil
}
