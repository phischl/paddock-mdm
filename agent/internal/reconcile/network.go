package reconcile

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // UUID version 5 is defined on SHA-1 (RFC 9562); it is a name, not a protection
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/phischl/paddock-mdm/agent/internal/paths"
	"github.com/phischl/paddock-mdm/pkg/bundle"
	"github.com/phischl/paddock-mdm/pkg/protocol"
)

// NetworkID is the plan and report ID of the bundle's network section (plan M22 decision 31).
const NetworkID = "network"

// The directories of the files the network reconciler writes (plan M22 decision 31) and its record.
const (
	NetworkCADir          = "/usr/local/share/ca-certificates/paddock"
	NetworkConnectionsDir = "/etc/NetworkManager/system-connections"
	NetworkRecord         = paths.NetworkDir + "/state.json"
)

// Messages of a failed network resource; each names the profile it concerns after a colon.
const (
	// MsgSecretUnreadable: a secret of the profile does not open with the device's key (plan M22 decision 92).
	MsgSecretUnreadable = "secret_unreadable"
	// MsgSecretInvalid: the opened secret cannot be a value of the keyfile (a control character, not UTF-8, or a
	// preshared key that is not the base64 of 32 bytes).
	MsgSecretInvalid = "secret_invalid"
	// MsgCACertificateMissing: a wpa_eap profile names a CA certificate the bundle does not carry (plan M22 decision 89).
	MsgCACertificateMissing = "ca_certificate_missing"
	// MsgNameConflict: two profiles of the bundle would write the same keyfile.
	MsgNameConflict = "name_conflict"
)

// File kinds of the network record.
const (
	networkKindCA        = "ca"
	networkKindWiFi      = "wifi"
	networkKindWireGuard = "wireguard"
)

// Network reconciles the network section: CA certificates, NetworkManager keyfiles of Wi-Fi and WireGuard profiles,
// and the device's own WireGuard keys (plan M22 decisions 31 to 34, ADR 0066 decisions 1 and 2). It reads, changes and
// removes only the files its record lists; it never brings a connection up and never touches another connection.
type Network struct {
	Sys System
	// EncryptionKey returns the device's private encryption key, which opens the bundle's secrets; nil: every secret
	// is unreadable.
	EncryptionKey func() ([]byte, error)
	// NewKey creates a WireGuard private key; nil: a random X25519 key.
	NewKey func() (*ecdh.PrivateKey, error)
}

// networkSpec is the spec of the network resource: the section with the bundle's device ID and secrets, which the
// keyfiles need (connection UUIDs, passphrases).
type networkSpec struct {
	DeviceID string          `json:"device_id"`
	Network  bundle.Network  `json:"network"`
	Secrets  []bundle.Secret `json:"secrets,omitempty"`
}

// NetworkResource is the network section of b as a resource; an empty section when b has none, so that the files of
// an earlier one are removed.
func NetworkResource(b *bundle.Bundle) (bundle.Resource, error) {
	s := networkSpec{DeviceID: b.DeviceID, Secrets: b.Secrets}
	if b.Network != nil {
		s.Network = *b.Network
	}
	spec, err := json.Marshal(s)
	return bundle.Resource{ID: NetworkID, Type: NetworkID, Spec: spec}, err
}

// Type implements Reconciler.
func (n *Network) Type() string { return NetworkID }

// networkRecord is /var/lib/paddock/network/state.json: the files the reconciler wrote, by path, and the key epoch
// and public key of every WireGuard key it holds, by profile ID.
type networkRecord struct {
	Files     map[string]networkFile     `json:"files,omitempty"`
	WireGuard map[string]wireGuardRecord `json:"wireguard,omitempty"`
}

type networkFile struct {
	ProfileID string `json:"profile_id"`
	Kind      string `json:"kind"`
	SHA256    string `json:"sha256"`
}

type wireGuardRecord struct {
	KeyEpoch  int64  `json:"key_epoch"`
	PublicKey string `json:"public_key"`
}

// errNetworkRecord fails the resource without any change: without its record the reconciler cannot tell its own
// files from others.
var errNetworkRecord = errors.New("network record unreadable")

func (n *Network) loadRecord() (networkRecord, bool, error) {
	data, _, err := n.Sys.ReadFile(NetworkRecord)
	if errors.Is(err, fs.ErrNotExist) {
		return networkRecord{Files: map[string]networkFile{}, WireGuard: map[string]wireGuardRecord{}}, false, nil
	}
	var rec networkRecord
	if err != nil || data == nil || json.Unmarshal(data, &rec) != nil {
		return rec, true, errNetworkRecord
	}
	if rec.Files == nil {
		rec.Files = map[string]networkFile{}
	}
	if rec.WireGuard == nil {
		rec.WireGuard = map[string]wireGuardRecord{}
	}
	return rec, true, nil
}

// saveRecord writes rec when it differs from *saved, the JSON last read or written, and updates *saved.
func (n *Network) saveRecord(rec networkRecord, saved *[]byte) error {
	data, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	if bytes.Equal(data, *saved) {
		return nil
	}
	if err := n.Sys.WritePrivateFile(NetworkRecord, append(data, '\n')); err != nil {
		return fmt.Errorf("network record: %w", err)
	}
	*saved = data
	return nil
}

// Residue reports whether files or keys of an earlier network section are on the device.
func (n *Network) Residue() bool {
	rec, found, err := n.loadRecord()
	return found && (err != nil || len(rec.Files) > 0 || len(rec.WireGuard) > 0)
}

// WireGuardKeys are the public keys the device holds, sorted by profile ID, for the check-in (plan M22 decision 32);
// nil without a readable record.
func (n *Network) WireGuardKeys() []protocol.WireGuardKey {
	rec, _, err := n.loadRecord()
	if err != nil {
		return nil
	}
	out := []protocol.WireGuardKey{}
	for _, id := range slices.Sorted(maps.Keys(rec.WireGuard)) {
		w := rec.WireGuard[id]
		out = append(out, protocol.WireGuardKey{ProfileID: id, PublicKey: w.PublicKey, KeyEpoch: w.KeyEpoch})
	}
	return out
}

func (n *Network) spec(r bundle.Resource) (networkSpec, []string, error) {
	var s networkSpec
	if err := json.Unmarshal(r.Spec, &s); err != nil {
		return s, nil, fmt.Errorf("%w: %w", ErrInvalidSpec, err)
	}
	// A wpa_eap profile without its CA certificate is held, not refused with the section (plan M22 decision 89): the
	// other profiles still apply.
	cas := map[string]bool{}
	for _, c := range s.Network.CACertificates {
		cas[c.ID] = true
	}
	var missing []string
	check := s.Network
	check.WiFi = slices.DeleteFunc(slices.Clone(s.Network.WiFi), func(w bundle.NetworkWiFi) bool {
		if w.EAP != nil && !cas[w.EAP.CACertificateID] {
			missing = append(missing, w.ID)
			return true
		}
		return false
	})
	if err := bundle.ValidateNetwork(check); err != nil {
		return s, nil, fmt.Errorf("%w: %w", ErrInvalidSpec, err)
	}
	if (len(s.Network.WiFi) > 0 || len(s.Network.WireGuard) > 0) && !canonicalUUID(s.DeviceID) {
		return s, nil, fmt.Errorf("%w: device_id is not a canonical UUID", ErrInvalidSpec)
	}
	return s, missing, nil
}

// canonicalUUID reports whether s is a lower-case UUID in the 8-4-4-4-12 form.
func canonicalUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, c := range s {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				return false
			}
		}
	}
	return true
}

// connectionUUID is the UUID version 5 of the profile ID in the namespace of the device ID (plan M22 decision 31):
// stable across renders, different on every device.
func connectionUUID(deviceID, profileID string) string {
	ns, _ := hex.DecodeString(strings.ReplaceAll(deviceID, "-", ""))
	h := sha1.New() //nolint:gosec // see the import
	h.Write(ns)
	h.Write([]byte(profileID))
	u := h.Sum(nil)[:16]
	u[6] = u[6]&0x0f | 0x50
	u[8] = u[8]&0x3f | 0x80
	x := hex.EncodeToString(u)
	return x[:8] + "-" + x[8:12] + "-" + x[12:16] + "-" + x[16:20] + "-" + x[20:]
}

func caPath(name string) string { return NetworkCADir + "/net-" + name + ".crt" }
func keyfilePath(name string) string {
	return NetworkConnectionsDir + "/paddock-" + name + ".nmconnection"
}
func wireGuardKeyPath(id string) string { return paths.NetworkDir + "/wg-" + id + ".key" }

// wantFile is a file the section asks for; data is nil while a WireGuard key still has to be created (Plan only).
type wantFile struct {
	data      []byte
	mode      fs.FileMode
	profileID string
	kind      string
}

// networkWant is the desired state of the section: the files to have, the profiles held as they are with their
// reasons, and the private keys of the WireGuard profiles.
type networkWant struct {
	files    map[string]wantFile
	held     map[string]bool
	problems []string
}

// hold keeps the files of a profile as they are and records why.
func (w *networkWant) hold(profileID, msg string) {
	w.held[profileID] = true
	w.problems = append(w.problems, msg+": "+profileID)
}

// currentKey returns the WireGuard private key of g when the device holds one for its epoch: a regular 0600 root
// file with the base64 of 32 bytes whose public half is the recorded one. Anything else is replaced by a new key.
func (n *Network) currentKey(rec networkRecord, g bundle.NetworkWireGuard) []byte {
	r, ok := rec.WireGuard[g.ID]
	if !ok || r.KeyEpoch != g.KeyEpoch {
		return nil
	}
	data, info, err := n.Sys.ReadFile(wireGuardKeyPath(g.ID))
	if err != nil || data == nil || info.Mode().Perm() != 0o600 {
		return nil
	}
	if uid, gid := n.Sys.Owner(info); uid != 0 || gid != 0 {
		return nil
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSuffix(string(data), "\n"))
	if err != nil || len(raw) != 32 {
		return nil
	}
	priv, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil || base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()) != r.PublicKey {
		return nil
	}
	return raw
}

// currentKeys are the private keys the device holds for the epochs of the section's WireGuard profiles.
func (n *Network) currentKeys(s networkSpec, rec networkRecord) map[string][]byte {
	keys := map[string][]byte{}
	for _, g := range s.Network.WireGuard {
		if k := n.currentKey(rec, g); k != nil {
			keys[g.ID] = k
		}
	}
	return keys
}

// secrets opens the bundle's secrets on demand with the device's key, which is loaded at most once.
type secrets struct {
	n      *Network
	b      bundle.Bundle
	key    []byte
	loaded bool
	keyErr error
}

func (s *secrets) open(id string) ([]byte, error) {
	if !s.loaded {
		s.loaded = true
		if s.n.EncryptionKey == nil {
			s.keyErr = errors.New("no device encryption key")
		} else {
			s.key, s.keyErr = s.n.EncryptionKey()
		}
	}
	if s.keyErr != nil {
		return nil, s.keyErr
	}
	return bundle.OpenSecret(&s.b, s.key, id)
}

// desired renders the files of the section. keys holds the private key of every WireGuard profile that has one; a
// profile without one gets a file with nil data when its keyfile is due.
func (n *Network) desired(s networkSpec, rec networkRecord, missingCA []string, keys map[string][]byte) networkWant {
	w := networkWant{files: map[string]wantFile{}, held: map[string]bool{}}
	sec := &secrets{n: n, b: bundle.Bundle{DeviceID: s.DeviceID, Secrets: s.Secrets}}
	// kept are the certificates that held wpa_eap profiles keep although the bundle no longer carries them (decision
	// 89); another CA of the same name must not replace one under the keyfile that names it.
	kept := map[string]bool{}
	for _, id := range missingCA {
		w.hold(id, MsgCACertificateMissing)
		i := slices.IndexFunc(s.Network.WiFi, func(wifi bundle.NetworkWiFi) bool { return wifi.ID == id })
		for path, f := range rec.Files {
			if f.Kind == networkKindCA && f.ProfileID == s.Network.WiFi[i].EAP.CACertificateID {
				kept[path] = true
			}
		}
	}
	cas := map[string]bundle.NetworkCA{}
	// Every entry claims the files and the interface it has or would get, also a held one (decision 94); two
	// claims on one name hold both entries.
	claims := map[string][]string{}
	claim := func(name, id string) { claims[name] = append(claims[name], id) }
	for _, c := range s.Network.CACertificates {
		claim(caPath(c.Name), c.ID)
	}
	for _, wifi := range s.Network.WiFi {
		claim(keyfilePath(wifi.Name), wifi.ID)
	}
	for _, g := range s.Network.WireGuard {
		if g.Address != "" {
			claim(keyfilePath(g.Name), g.ID)
			claim("interface "+bundle.WireGuardInterfaceName(g.ID), g.ID)
		}
	}
	add := func(path string, f wantFile) { w.files[path] = f }
	for _, c := range s.Network.CACertificates {
		cas[c.ID] = c
		pem := c.PEM
		if !strings.HasSuffix(pem, "\n") {
			pem += "\n"
		}
		if kept[caPath(c.Name)] {
			w.hold(c.ID, MsgNameConflict)
			continue
		}
		add(caPath(c.Name), wantFile{data: []byte(pem), mode: 0o644, profileID: c.ID, kind: networkKindCA})
	}
	for _, wifi := range s.Network.WiFi {
		if w.held[wifi.ID] {
			continue
		}
		if wifi.EAP != nil && w.held[wifi.EAP.CACertificateID] {
			w.hold(wifi.ID, MsgNameConflict)
			continue
		}
		var psk []byte
		if wifi.PSKSecretID != "" {
			v, msg := openValue(sec, wifi.PSKSecretID, validPSK)
			if msg != "" {
				w.hold(wifi.ID, msg)
				continue
			}
			psk = v
		}
		ca := ""
		if wifi.EAP != nil {
			ca = caPath(cas[wifi.EAP.CACertificateID].Name)
		}
		add(keyfilePath(wifi.Name), wantFile{data: renderWiFi(s.DeviceID, wifi, psk, ca), mode: 0o600, profileID: wifi.ID, kind: networkKindWiFi})
	}
	for _, g := range s.Network.WireGuard {
		if g.Address == "" {
			continue
		}
		var preshared []byte
		if id := g.Peer.PresharedKeySecretID; id != "" {
			v, msg := openValue(sec, id, func(v []byte) bool { return bundle.ValidWireGuardKey(string(v)) })
			if msg != "" {
				w.hold(g.ID, msg)
				continue
			}
			preshared = v
		}
		f := wantFile{mode: 0o600, profileID: g.ID, kind: networkKindWireGuard}
		if priv := keys[g.ID]; priv != nil {
			f.data = renderWireGuard(s.DeviceID, g, priv, preshared)
		}
		add(keyfilePath(g.Name), f)
	}
	for _, path := range slices.Sorted(maps.Keys(claims)) {
		if ids := claims[path]; len(ids) > 1 {
			for _, id := range ids {
				w.hold(id, MsgNameConflict)
			}
		}
	}
	for path, f := range w.files {
		if w.held[f.profileID] {
			delete(w.files, path)
		}
	}
	slices.Sort(w.problems)
	w.problems = slices.Compact(w.problems)
	return w
}

// openValue opens a secret and checks it; msg is the reason the profile is held, "" on success.
func openValue(sec *secrets, id string, valid func([]byte) bool) ([]byte, string) {
	v, err := sec.open(id)
	if err != nil {
		return nil, MsgSecretUnreadable
	}
	if !valid(v) {
		return nil, MsgSecretInvalid
	}
	return v, ""
}

// validPSK accepts a passphrase that a keyfile can carry: UTF-8 without control characters.
func validPSK(v []byte) bool {
	return len(v) > 0 && utf8.Valid(v) && !strings.ContainsFunc(string(v), unicode.IsControl)
}

// kfString escapes a keyfile string value: GKeyFile reads \\ as a backslash and \s as a leading space.
func kfString(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	if strings.HasPrefix(s, " ") {
		s = `\s` + s[1:]
	}
	return s
}

// kfSSID writes an SSID as text when NetworkManager reads it back unchanged, else as its bytes ("104;105;"): a
// semicolon, a backslash, a byte outside printable ASCII or a space at either end would be read differently.
func kfSSID(ssid string) string {
	plain := !strings.HasPrefix(ssid, " ") && !strings.HasSuffix(ssid, " ")
	for i := 0; i < len(ssid) && plain; i++ {
		c := ssid[i]
		plain = c >= 0x20 && c <= 0x7e && c != ';' && c != '\\'
	}
	if plain {
		return ssid
	}
	var b strings.Builder
	for i := 0; i < len(ssid); i++ {
		fmt.Fprintf(&b, "%d;", ssid[i])
	}
	return b.String()
}

func connectionHeader(b *strings.Builder, deviceID, id, name, typ string, autoconnect bool) {
	b.WriteString(managedHeader)
	b.WriteString("[connection]\n")
	b.WriteString("id=paddock-" + name + "\n")
	b.WriteString("uuid=" + connectionUUID(deviceID, id) + "\n")
	b.WriteString("type=" + typ + "\n")
	if typ == "wireguard" {
		b.WriteString("interface-name=" + bundle.WireGuardInterfaceName(id) + "\n")
	}
	fmt.Fprintf(b, "autoconnect=%t\n", autoconnect)
}

// renderWiFi renders the keyfile of a Wi-Fi profile (plan M22 §6.5); caCert is the CA file of a wpa_eap profile.
func renderWiFi(deviceID string, w bundle.NetworkWiFi, psk []byte, caCert string) []byte {
	var b strings.Builder
	connectionHeader(&b, deviceID, w.ID, w.Name, "wifi", w.Autoconnect)
	b.WriteString("[wifi]\n")
	b.WriteString("ssid=" + kfSSID(w.SSID) + "\n")
	fmt.Fprintf(&b, "hidden=%t\n", w.Hidden)
	b.WriteString("[wifi-security]\n")
	if w.Security == bundle.WiFiSecurityPSK {
		b.WriteString("key-mgmt=wpa-psk\n")
		b.WriteString("psk=" + kfString(string(psk)) + "\n")
	} else {
		b.WriteString("key-mgmt=wpa-eap\n")
		b.WriteString("[802-1x]\n")
		b.WriteString("eap=" + w.EAP.Method + ";\n")
		if w.EAP.Method == bundle.EAPMethodTTLS {
			b.WriteString("phase2-auth=pap\n")
		} else {
			b.WriteString("phase2-auth=mschapv2\n")
		}
		b.WriteString("ca-cert=" + caCert + "\n")
		b.WriteString("domain-suffix-match=" + w.EAP.DomainSuffixMatch + "\n")
		if w.EAP.AnonymousIdentity != "" {
			b.WriteString("anonymous-identity=" + kfString(w.EAP.AnonymousIdentity) + "\n")
		}
		b.WriteString("password-flags=1\n")
	}
	b.WriteString("[ipv4]\nmethod=auto\n[ipv6]\nmethod=auto\n")
	return []byte(b.String())
}

// renderWireGuard renders the keyfile of a WireGuard profile with the device's private key (plan M22 §6.5 as amended
// on 2026-12-16 b); the DNS servers are IPv4 addresses (decision 96).
func renderWireGuard(deviceID string, g bundle.NetworkWireGuard, priv, preshared []byte) []byte {
	var b strings.Builder
	connectionHeader(&b, deviceID, g.ID, g.Name, "wireguard", g.Autoconnect)
	b.WriteString("[wireguard]\n")
	b.WriteString("private-key=" + base64.StdEncoding.EncodeToString(priv) + "\n")
	b.WriteString("[wireguard-peer." + g.Peer.PublicKey + "]\n")
	b.WriteString("endpoint=" + g.Peer.Endpoint + "\n")
	b.WriteString("allowed-ips=" + strings.Join(g.Peer.AllowedIPs, ";") + ";\n")
	fmt.Fprintf(&b, "persistent-keepalive=%d\n", g.Peer.PersistentKeepalive)
	if preshared != nil {
		b.WriteString("preshared-key=" + string(preshared) + "\n")
		b.WriteString("preshared-key-flags=0\n")
	}
	b.WriteString("[ipv4]\nmethod=manual\n")
	b.WriteString("address1=" + g.Address + "\n")
	if len(g.DNS) > 0 {
		b.WriteString("dns=" + strings.Join(g.DNS, ";") + ";\n")
	}
	b.WriteString("[ipv6]\nmethod=disabled\n")
	return []byte(b.String())
}

// fileIsWanted reports whether path is a regular root-owned file with data and mode.
func (n *Network) fileIsWanted(path string, f wantFile) bool {
	if f.data == nil {
		return false
	}
	data, info, err := n.Sys.ReadFile(path)
	if err != nil || data == nil || !bytes.Equal(data, f.data) || info.Mode().Perm() != f.mode {
		return false
	}
	uid, gid := n.Sys.Owner(info)
	return uid == 0 && gid == 0
}

// stale are the recorded files the section no longer asks for, sorted, without those of held profiles. A held
// wpa_eap profile also keeps the certificate it names, so that its keyfile is never left without its CA.
func stale(s networkSpec, rec networkRecord, w networkWant) []string {
	keep := maps.Clone(w.held)
	for _, wifi := range s.Network.WiFi {
		if w.held[wifi.ID] && wifi.EAP != nil {
			keep[wifi.EAP.CACertificateID] = true
		}
	}
	var out []string
	for _, path := range slices.Sorted(maps.Keys(rec.Files)) {
		if _, ok := w.files[path]; !ok && !keep[rec.Files[path].ProfileID] {
			out = append(out, path)
		}
	}
	return out
}

// staleKeys are the WireGuard profiles of the record that left the section, sorted.
func staleKeys(s networkSpec, rec networkRecord) []string {
	var out []string
	for _, id := range slices.Sorted(maps.Keys(rec.WireGuard)) {
		if !slices.ContainsFunc(s.Network.WireGuard, func(g bundle.NetworkWireGuard) bool { return g.ID == id }) {
			out = append(out, id)
		}
	}
	return out
}

func problemsErr(problems []string) error {
	if len(problems) == 0 {
		return nil
	}
	return errors.New(strings.Join(problems, "; "))
}

// Plan implements Reconciler. Its lines name profiles and paths, never content. A held profile makes Plan fail only
// when nothing else is due, so that a drift pass still corrects the other profiles.
func (n *Network) Plan(_ context.Context, r bundle.Resource) ([]string, error) {
	s, missing, err := n.spec(r)
	if err != nil {
		return nil, err
	}
	rec, _, err := n.loadRecord()
	if err != nil {
		return nil, err
	}
	var out []string
	keys := n.currentKeys(s, rec)
	w := n.desired(s, rec, missing, keys)
	for _, g := range s.Network.WireGuard {
		if keys[g.ID] == nil && !w.held[g.ID] {
			out = append(out, "network key "+g.ID)
		}
	}
	for _, path := range slices.Sorted(maps.Keys(w.files)) {
		if !n.fileIsWanted(path, w.files[path]) {
			out = append(out, "network write "+path)
		}
	}
	for _, path := range stale(s, rec, w) {
		out = append(out, "network remove "+path)
	}
	for _, id := range staleKeys(s, rec) {
		out = append(out, "network remove "+wireGuardKeyPath(id))
	}
	if len(out) == 0 {
		return nil, problemsErr(w.problems)
	}
	return out, nil
}

// Apply implements Reconciler: keys, certificates and keyfiles, then update-ca-certificates and nmcli connection
// reload. A held profile keeps its files and fails the resource after everything else was applied.
func (n *Network) Apply(ctx context.Context, r bundle.Resource) Result {
	s, missing, err := n.spec(r)
	if err != nil {
		return errorResult(r.ID, err)
	}
	rec, found, err := n.loadRecord()
	if err != nil {
		return errorResult(r.ID, err)
	}
	var saved []byte
	if found {
		saved, _ = json.Marshal(rec)
	}
	changed := false
	var errs []error
	keys := n.currentKeys(s, rec)
	// A held profile keeps its key as it is, also a missing or replaced one (decision 92): a new key would stop the
	// keyfile it keeps from working.
	held := n.desired(s, rec, missing, keys).held
	for _, g := range s.Network.WireGuard {
		if keys[g.ID] != nil || held[g.ID] {
			continue
		}
		k, err := n.createKey(rec, g)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		keys[g.ID], changed = k, true
	}
	w := n.desired(s, rec, missing, keys)
	var writes []string
	for _, path := range slices.Sorted(maps.Keys(w.files)) {
		if f := w.files[path]; f.data != nil && !n.fileIsWanted(path, f) {
			writes = append(writes, path)
		}
	}
	for _, path := range writes {
		f := w.files[path]
		sum := sha256.Sum256(f.data)
		rec.Files[path] = networkFile{ProfileID: f.profileID, Kind: f.kind, SHA256: hex.EncodeToString(sum[:])}
	}
	// The record lists a file before it is written, so that it is always known as Paddock's.
	if err := n.saveRecord(rec, &saved); err != nil {
		return errorResult(r.ID, err)
	}
	caChanged, connChanged := false, false
	write := func(kind string) {
		for _, path := range writes {
			if f := w.files[path]; (f.kind == networkKindCA) == (kind == networkKindCA) {
				if err := n.Sys.WriteFileAtomic(path, f.data, f.mode, 0, 0); err != nil {
					errs = append(errs, fmt.Errorf("network %s: %w", path, err))
					continue
				}
				changed = true
				if kind == networkKindCA {
					caChanged = true
				} else {
					connChanged = true
				}
			}
		}
	}
	gone := stale(s, rec, w)
	write(networkKindCA)
	removed, err := n.removeConnections(ctx, s.DeviceID, rec, gone)
	if err != nil {
		errs = append(errs, err)
	}
	connChanged = connChanged || removed
	write(networkKindWiFi)
	if connChanged {
		changed = true
		if out, exit, err := n.Sys.Nmcli(ctx, "connection", "reload"); err != nil || exit != 0 {
			errs = append(errs, fmt.Errorf("nmcli connection reload: exit %d: %s %v", exit, lastLine(out), err))
		}
	}
	for _, path := range gone {
		if rec.Files[path].Kind != networkKindCA {
			continue
		}
		if err := n.Sys.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, fmt.Errorf("network %s: %w", path, err))
			continue
		}
		delete(rec.Files, path)
		caChanged, changed = true, true
	}
	if caChanged {
		if out, exit, err := n.Sys.UpdateCACertificates(ctx); err != nil || exit != 0 {
			errs = append(errs, fmt.Errorf("update-ca-certificates: exit %d: %s %v", exit, lastLine(out), err))
		}
	}
	for _, id := range staleKeys(s, rec) {
		if err := n.Sys.Remove(wireGuardKeyPath(id)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, fmt.Errorf("network %s: %w", wireGuardKeyPath(id), err))
			continue
		}
		delete(rec.WireGuard, id)
		changed = true
	}
	if err := n.saveRecord(rec, &saved); err != nil {
		errs = append(errs, err)
	}
	if p := problemsErr(w.problems); p != nil {
		errs = append([]error{p}, errs...)
	}
	if err := errors.Join(errs...); err != nil {
		return errorResult(r.ID, err)
	}
	if !changed {
		return Result{ID: r.ID, Status: OK}
	}
	return Result{ID: r.ID, Status: Changed}
}

// createKey replaces the key file of g with a new X25519 key and records the bundle's epoch (ADR 0066 decision 2).
// Errors never carry key material.
func (n *Network) createKey(rec networkRecord, g bundle.NetworkWireGuard) ([]byte, error) {
	newKey := n.NewKey
	if newKey == nil {
		newKey = func() (*ecdh.PrivateKey, error) { return ecdh.X25519().GenerateKey(rand.Reader) }
	}
	k, err := newKey()
	if err != nil {
		return nil, fmt.Errorf("wireguard key %s: %w", g.ID, err)
	}
	priv := k.Bytes()
	if err := n.Sys.WritePrivateFile(wireGuardKeyPath(g.ID), []byte(base64.StdEncoding.EncodeToString(priv)+"\n")); err != nil {
		return nil, fmt.Errorf("wireguard key %s: %w", g.ID, err)
	}
	rec.WireGuard[g.ID] = wireGuardRecord{KeyEpoch: g.KeyEpoch, PublicKey: base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())}
	return priv, nil
}

// removeConnections removes the stale keyfiles of gone; an active WireGuard connection is brought down first, by
// the UUID Paddock gave it, and a keyfile whose connection could not be brought down stays for the next pass.
func (n *Network) removeConnections(ctx context.Context, deviceID string, rec networkRecord, gone []string) (bool, error) {
	var active []string
	listed := false
	removed := false
	var errs []error
	for _, path := range gone {
		f := rec.Files[path]
		if f.Kind == networkKindCA {
			continue
		}
		if f.Kind == networkKindWireGuard {
			if !listed {
				out, exit, err := n.Sys.Nmcli(ctx, "-t", "-f", "UUID", "connection", "show", "--active")
				if err != nil || exit != 0 {
					errs = append(errs, fmt.Errorf("nmcli active connections: exit %d: %v", exit, err))
					continue
				}
				listed, active = true, strings.Fields(out)
			}
			if u := connectionUUID(deviceID, f.ProfileID); slices.Contains(active, u) {
				if out, exit, err := n.Sys.Nmcli(ctx, "connection", "down", "uuid", u); err != nil || exit != 0 {
					errs = append(errs, fmt.Errorf("nmcli connection down %s: exit %d: %s %v", u, exit, lastLine(out), err))
					continue
				}
			}
		}
		if err := n.Sys.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, fmt.Errorf("network %s: %w", path, err))
			continue
		}
		delete(rec.Files, path)
		removed = true
	}
	return removed, errors.Join(errs...)
}
