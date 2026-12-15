package compiler

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/pkg/bundle"
	"github.com/phischl/paddock-mdm/server/internal/adapters/postgres/pgstore"
	"github.com/phischl/paddock-mdm/server/internal/domain/managedconfig"
	"github.com/phischl/paddock-mdm/server/internal/domain/network"
)

// Compile warning codes of the network section (plan M22 decisions 25 and 29).
const (
	// WarningAddressPoolExhausted: the device has no peer row for a WireGuard profile and the profile's pool has no
	// free address; the entry is rendered with address "" (params profile_id).
	WarningAddressPoolExhausted = "address_pool_exhausted"
	// WarningNetworkProfileConflict: several device groups of the device define a CA certificate or Wi-Fi profile of
	// the same name; the one with the smallest ID applies (params kind, resource_id of the winner, losers).
	WarningNetworkProfileConflict = "network_profile_conflict"
	// WarningNetworkCAMissing: a Wi-Fi profile names a CA certificate that does not apply to the device, so the
	// profile is left out (params resource_id, ca_certificate_id).
	WarningNetworkCAMissing = "network_ca_missing"
)

// maxConflictLosers bounds the losers a conflict warning names, so its params stay within the stored limit.
const maxConflictLosers = 10

// orgNetwork are the organization's network profiles and the WireGuard entries of the compiled devices, from the
// compile's snapshot.
type orgNetwork struct {
	cas       []network.Scoped[bundle.NetworkCA]
	wifi      []network.Scoped[bundle.NetworkWiFi]
	wireguard map[uuid.UUID][]pgstore.ListWireGuardProfilesForDeviceRow
	exhausted map[uuid.UUID]bool
}

// loadNetwork reads the network profiles and, for the devices ids, the WireGuard profiles they receive
// (ListWireGuardProfilesForDevice, the one query that decides it: audience, administrator's revocation and the Lock
// and Destroy block of decision 58).
func loadNetwork(ctx context.Context, q *pgstore.Queries, ids []uuid.UUID) (*orgNetwork, error) {
	n := &orgNetwork{wireguard: map[uuid.UUID][]pgstore.ListWireGuardProfilesForDeviceRow{}, exhausted: map[uuid.UUID]bool{}}
	cas, err := q.ListNetworkCACertificatesForCompile(ctx)
	if err != nil {
		return nil, fmt.Errorf("list network CA certificates: %w", err)
	}
	for _, c := range cas {
		n.cas = append(n.cas, network.Scoped[bundle.NetworkCA]{ID: c.ID, GroupID: scopeOf(c.DeviceGroupID), Name: c.Name,
			Value: bundle.NetworkCA{ID: c.ID.String(), Name: c.Name, PEM: c.Pem}})
	}
	wifi, err := q.ListNetworkWiFiProfilesForCompile(ctx)
	if err != nil {
		return nil, fmt.Errorf("list Wi-Fi profiles: %w", err)
	}
	for _, w := range wifi {
		v := bundle.NetworkWiFi{ID: w.ID.String(), Name: w.Name, SSID: w.Ssid, Hidden: w.Hidden, Autoconnect: w.Autoconnect,
			Security: w.Security}
		if w.PskSecretID.Valid {
			v.PSKSecretID = w.PskSecretID.UUID.String()
		}
		if len(w.Eap) > 0 && string(w.Eap) != "null" {
			v.EAP = &bundle.NetworkEAP{}
			if err := json.Unmarshal(w.Eap, v.EAP); err != nil {
				return nil, fmt.Errorf("decode the eap settings of Wi-Fi profile %s: %w", w.ID, err)
			}
		}
		n.wifi = append(n.wifi, network.Scoped[bundle.NetworkWiFi]{ID: w.ID, GroupID: scopeOf(w.DeviceGroupID), Name: w.Name, Value: v})
	}
	rows, err := q.ListWireGuardProfilesForDevice(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("list the WireGuard profiles of the devices: %w", err)
	}
	for _, r := range rows {
		n.wireguard[r.DeviceID] = append(n.wireguard[r.DeviceID], r)
	}
	if len(rows) > 0 {
		pools, err := q.ListWireGuardPoolUse(ctx)
		if err != nil {
			return nil, fmt.Errorf("list the use of the WireGuard pools: %w", err)
		}
		for _, p := range pools {
			n.exhausted[p.ID] = network.PoolExhausted(int(p.PrefixLength), p.Peers)
		}
	}
	return n, nil
}

// section renders the network section of a device in groups (plan M22 decision 29): the CA certificates and Wi-Fi
// profiles resolved like managed files, every WireGuard profile the device receives with the key epoch and the address
// of its peer row, sorted by ID. It is nil when nothing applies. A section that fails the agent's rules is an error:
// the device then keeps its previous bundle.
func (n *orgNetwork) section(device uuid.UUID, groups []uuid.UUID) (*bundle.Network, []compileWarning, error) {
	if n == nil {
		return nil, nil, nil
	}
	var out bundle.Network
	var warnings []compileWarning
	cas, conflicts := network.Resolve(n.cas, groups)
	warnings = append(warnings, conflictWarnings(network.KindCACertificate, conflicts)...)
	carried := map[string]bool{}
	for _, c := range cas {
		out.CACertificates = append(out.CACertificates, c.Value)
		carried[c.Value.ID] = true
	}
	wifi, conflicts := network.Resolve(n.wifi, groups)
	warnings = append(warnings, conflictWarnings(network.KindWiFi, conflicts)...)
	for _, w := range wifi {
		v := w.Value
		if v.EAP != nil && !carried[v.EAP.CACertificateID] {
			warnings = append(warnings, compileWarning{code: WarningNetworkCAMissing,
				params: map[string]any{"resource_id": v.ID, "ca_certificate_id": v.EAP.CACertificateID}})
			continue
		}
		if v.EAP != nil {
			eap := *v.EAP
			v.EAP = &eap
		}
		out.WiFi = append(out.WiFi, v)
	}
	for _, r := range n.wireguard[device] {
		g := bundle.NetworkWireGuard{ID: r.ProfileID.String(), Name: r.Name, Autoconnect: r.Autoconnect, Address: r.Address,
			KeyEpoch: r.KeyEpoch, DNS: slices.Clone(r.Dns), Peer: bundle.NetworkWireGuardPeer{PublicKey: r.PeerPublicKey,
				Endpoint: r.PeerEndpoint, AllowedIPs: slices.Clone(r.PeerAllowedIps), PersistentKeepalive: int(r.PeerPersistentKeepalive)}}
		if r.PresharedKeySecretID.Valid {
			g.Peer.PresharedKeySecretID = r.PresharedKeySecretID.UUID.String()
		}
		if !r.HasPeer && n.exhausted[r.ProfileID] {
			warnings = append(warnings, compileWarning{code: WarningAddressPoolExhausted, params: map[string]any{"profile_id": g.ID}})
		}
		out.WireGuard = append(out.WireGuard, g)
	}
	if len(out.CACertificates)+len(out.WiFi)+len(out.WireGuard) == 0 {
		return nil, warnings, nil
	}
	if err := bundle.ValidateNetwork(out); err != nil {
		return nil, warnings, fmt.Errorf("network section: %w", err)
	}
	return &out, warnings, nil
}

func conflictWarnings(kind string, conflicts []managedconfig.Conflict) []compileWarning {
	out := make([]compileWarning, 0, len(conflicts))
	for _, c := range conflicts {
		losers := make([]string, 0, min(len(c.Losers), maxConflictLosers))
		for _, l := range c.Losers[:min(len(c.Losers), maxConflictLosers)] {
			losers = append(losers, l.String())
		}
		out = append(out, compileWarning{code: WarningNetworkProfileConflict,
			params: map[string]any{"kind": kind, "resource_id": c.Winner.String(), "losers": losers}})
	}
	return out
}

// networkSecretUses are the Wi-Fi passphrases and WireGuard preshared keys of b's network section; each use's drop
// removes its profile from the section.
func networkSecretUses(b *bundle.Bundle) []secretUse {
	if b.Network == nil {
		return nil
	}
	var uses []secretUse
	for _, w := range b.Network.WiFi {
		if w.PSKSecretID == "" {
			continue
		}
		id := w.ID
		uses = append(uses, secretUse{resource: network.KindWiFi + ":" + id, secrets: []uuid.UUID{uuid.MustParse(w.PSKSecretID)},
			drop: func() {
				b.Network.WiFi = slices.DeleteFunc(b.Network.WiFi, func(x bundle.NetworkWiFi) bool { return x.ID == id })
			}})
	}
	for _, g := range b.Network.WireGuard {
		if g.Peer.PresharedKeySecretID == "" {
			continue
		}
		id := g.ID
		uses = append(uses, secretUse{resource: network.KindWireGuard + ":" + id,
			secrets: []uuid.UUID{uuid.MustParse(g.Peer.PresharedKeySecretID)},
			drop: func() {
				b.Network.WireGuard = slices.DeleteFunc(b.Network.WireGuard, func(x bundle.NetworkWireGuard) bool { return x.ID == id })
			}})
	}
	return uses
}

// emptyNetwork reports whether a network section carries nothing after its secret uses were dropped.
func emptyNetwork(n *bundle.Network) bool {
	return n == nil || len(n.CACertificates)+len(n.WiFi)+len(n.WireGuard) == 0
}

// scopeOf is the device group of a scoped definition, nil for the organization.
func scopeOf(id uuid.NullUUID) *uuid.UUID {
	if !id.Valid {
		return nil
	}
	return &id.UUID
}
