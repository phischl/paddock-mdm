package compiler

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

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
// of its peer row, sorted by ID. It is nil when nothing applies. shadowed are, by the ID of each rendered Wi-Fi entry
// with a passphrase, the other Wi-Fi profiles of its name that target the device (networkSecretUses). A section that
// fails the agent's rules is an error: the device then keeps its previous bundle.
func (n *orgNetwork) section(device uuid.UUID, groups []uuid.UUID) (*bundle.Network, map[string][]string, []compileWarning, error) {
	if n == nil {
		return nil, nil, nil, nil
	}
	var out bundle.Network
	var warnings []compileWarning
	shadowed := map[string][]string{}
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
		if v.PSKSecretID != "" {
			for _, o := range n.wifi {
				if o.Name == v.Name && o.ID.String() != v.ID && (o.GroupID == nil || slices.Contains(groups, *o.GroupID)) {
					shadowed[v.ID] = append(shadowed[v.ID], o.ID.String())
				}
			}
		}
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
		return nil, nil, warnings, nil
	}
	if err := bundle.ValidateNetwork(out); err != nil {
		return nil, nil, warnings, fmt.Errorf("network section: %w", err)
	}
	return &out, shadowed, warnings, nil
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

// Resource IDs of the network profiles among the secret uses and their stored copies (plan M22 decision 89).
const (
	caResource        = "network:" + network.KindCACertificate + ":"
	wifiResource      = "network:" + network.KindWiFi + ":"
	wireGuardResource = "network:" + network.KindWireGuard + ":"
)

// networkTooOld is one agent_too_old warning for each entry of n that an agent older than secretsAgent does not get and
// that sealSecrets does not already report with secrets_unsupported, so each left-out entry has exactly one warning
// (plan M22 decision 104).
func networkTooOld(n *bundle.Network) []compileWarning {
	if n == nil {
		return nil
	}
	var warnings []compileWarning
	add := func(resource string) {
		warnings = append(warnings, compileWarning{code: WarningAgentTooOld,
			params: map[string]any{"resource": resource, "required_version": secretsAgent}})
	}
	for _, c := range n.CACertificates {
		add(caResource + c.ID)
	}
	for _, w := range n.WiFi {
		if w.PSKSecretID == "" {
			add(wifiResource + w.ID)
		}
	}
	for _, g := range n.WireGuard {
		if g.Peer.PresharedKeySecretID == "" {
			add(wireGuardResource + g.ID)
		}
	}
	return warnings
}

// wifiCopy is the stored copy of a Wi-Fi entry: the entry as published and, for wpa_eap, the CA certificate entry it
// named in that bundle (plan M22 decision 89), so a carried entry keeps the trust the device already had.
type wifiCopy struct {
	bundle.NetworkWiFi
	CA *bundle.NetworkCA `json:"ca,omitempty"`
}

// networkSecretUses are the Wi-Fi passphrases and WireGuard preshared keys of b's network section. Every one carries
// (plan M22 decisions 87 and 88, design contract point 8): a device whose network secret cannot be sealed keeps the
// profile it has in its last published form instead of losing a profile that may be its way onto the network, while
// the rest of its bundle is published. shadowed are, by the ID of a rendered Wi-Fi entry, the other Wi-Fi profiles
// of the same name that still target the device (resolution, decision 25): one of them the device has is carried in
// place of the entry while the entry cannot be sealed (decision 88, resolution switch).
func networkSecretUses(b *bundle.Bundle, shadowed map[string][]string) []secretUse {
	if b.Network == nil {
		return nil
	}
	var uses []secretUse
	for _, w := range b.Network.WiFi {
		if w.PSKSecretID == "" {
			continue
		}
		u := secretUse{resource: wifiResource + w.ID, secrets: []uuid.UUID{uuid.MustParse(w.PSKSecretID)},
			spec: mustJSON(wifiCopy{NetworkWiFi: w, CA: caOf(b.Network, w)}), drop: func() { removeWiFi(b, w.ID) },
			carry: func(prev json.RawMessage) error { return carryWiFi(b, w.ID, prev) }}
		for _, old := range shadowed[w.ID] {
			u.previous = append(u.previous, secretUse{resource: wifiResource + old, drop: func() {},
				carry: func(prev json.RawMessage) error { return carryWiFi(b, old, prev) }})
		}
		uses = append(uses, u)
	}
	for _, g := range b.Network.WireGuard {
		if g.Peer.PresharedKeySecretID == "" {
			continue
		}
		uses = append(uses, secretUse{resource: wireGuardResource + g.ID,
			secrets: []uuid.UUID{uuid.MustParse(g.Peer.PresharedKeySecretID)}, spec: mustJSON(g),
			drop:  func() { removeWireGuard(b, g.ID) },
			carry: func(prev json.RawMessage) error { return carryWireGuard(b, g.ID, prev) }})
	}
	return uses
}

// caOf is the CA certificate entry the wpa_eap entry w names in n, or nil.
func caOf(n *bundle.Network, w bundle.NetworkWiFi) *bundle.NetworkCA {
	if w.EAP == nil {
		return nil
	}
	for _, c := range n.CACertificates {
		if c.ID == w.EAP.CACertificateID {
			return &c
		}
	}
	return nil
}

func mustJSON(v any) json.RawMessage {
	raw, err := json.Marshal(v)
	if err != nil {
		panic(fmt.Sprintf("encode a network entry: %v", err))
	}
	return raw
}

// removeWiFi leaves the Wi-Fi entry id out of b; a section left empty is removed.
func removeWiFi(b *bundle.Bundle, id string) {
	if b.Network == nil {
		return
	}
	b.Network.WiFi = slices.DeleteFunc(b.Network.WiFi, func(w bundle.NetworkWiFi) bool { return w.ID == id })
	dropEmpty(b)
}

// removeWireGuard leaves the WireGuard entry id out of b; a section left empty is removed.
func removeWireGuard(b *bundle.Bundle, id string) {
	if b.Network == nil {
		return
	}
	b.Network.WireGuard = slices.DeleteFunc(b.Network.WireGuard, func(g bundle.NetworkWireGuard) bool { return g.ID == id })
	dropEmpty(b)
}

func dropEmpty(b *bundle.Bundle) {
	if len(b.Network.CACertificates)+len(b.Network.WiFi)+len(b.Network.WireGuard) == 0 {
		b.Network = nil
	}
}

// carryWiFi puts the published copy prev of the Wi-Fi entry id into b in place of the rendered entry of that ID, if
// any, with the CA certificate entry it named when the render has no entry of that ID (plan M22 decisions 88 and
// 89). It changes nothing and fails when the copy is not that entry or the section would break the agent's rules.
func carryWiFi(b *bundle.Bundle, id string, prev json.RawMessage) error {
	var c wifiCopy
	if err := json.Unmarshal(prev, &c); err != nil {
		return fmt.Errorf("decode the copy of Wi-Fi profile %s: %w", id, err)
	}
	if c.ID != id {
		return fmt.Errorf("the copy of Wi-Fi profile %s names profile %q", id, c.ID)
	}
	n := cloneNetwork(b.Network)
	n.WiFi = slices.DeleteFunc(n.WiFi, func(w bundle.NetworkWiFi) bool { return w.ID == id })
	n.WiFi = insertSorted(n.WiFi, c.NetworkWiFi, func(w bundle.NetworkWiFi) string { return w.ID })
	if c.CA != nil && !slices.ContainsFunc(n.CACertificates, func(x bundle.NetworkCA) bool { return x.ID == c.CA.ID }) {
		n.CACertificates = insertSorted(n.CACertificates, *c.CA, func(x bundle.NetworkCA) string { return x.ID })
	}
	if err := bundle.ValidateNetwork(n); err != nil {
		return fmt.Errorf("carry Wi-Fi profile %s: %w", id, err)
	}
	b.Network = &n
	return nil
}

// carryWireGuard puts the published copy prev of the WireGuard entry id into b in place of the rendered one (plan M22
// decisions 88 and 90: the old key epoch and address stay until the device can be compiled freshly).
func carryWireGuard(b *bundle.Bundle, id string, prev json.RawMessage) error {
	var g bundle.NetworkWireGuard
	if err := json.Unmarshal(prev, &g); err != nil {
		return fmt.Errorf("decode the copy of WireGuard profile %s: %w", id, err)
	}
	if g.ID != id {
		return fmt.Errorf("the copy of WireGuard profile %s names profile %q", id, g.ID)
	}
	n := cloneNetwork(b.Network)
	n.WireGuard = slices.DeleteFunc(n.WireGuard, func(x bundle.NetworkWireGuard) bool { return x.ID == id })
	n.WireGuard = insertSorted(n.WireGuard, g, func(x bundle.NetworkWireGuard) string { return x.ID })
	if err := bundle.ValidateNetwork(n); err != nil {
		return fmt.Errorf("carry WireGuard profile %s: %w", id, err)
	}
	b.Network = &n
	return nil
}

func cloneNetwork(n *bundle.Network) bundle.Network {
	if n == nil {
		return bundle.Network{}
	}
	return bundle.Network{CACertificates: slices.Clone(n.CACertificates), WiFi: slices.Clone(n.WiFi),
		WireGuard: slices.Clone(n.WireGuard)}
}

// insertSorted inserts v into list, which is sorted by id, at its place.
func insertSorted[T any](list []T, v T, id func(T) string) []T {
	i, _ := slices.BinarySearchFunc(list, id(v), func(e T, target string) int { return strings.Compare(id(e), target) })
	return slices.Insert(list, i, v)
}

// scopeOf is the device group of a scoped definition, nil for the organization.
func scopeOf(id uuid.NullUUID) *uuid.UUID {
	if !id.Valid {
		return nil
	}
	return &id.UUID
}
