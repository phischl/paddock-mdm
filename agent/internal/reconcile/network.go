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
	"path/filepath"
	"slices"
	"strings"
	"time"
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

// The netplan copy NetworkManager makes of a connection a user edits on Ubuntu (plan M22 amendment 2026-12-17 e, fact
// 2, and decisions 126 and 127): netplanDir holds 90-NM-<connection UUID>.yaml, netplanRunDir its rendering. The two
// forms netplan-NM-<connection UUID>.nmconnection and netplan-NM-<connection UUID>-*.nmconnection are those of a Wi-Fi
// connection and of other types; a WireGuard connection is rendered as netplan-<interface name>.nmconnection, which
// NetworkManager drops on the reload after its YAML file is removed (plan M22 decision 127).
const (
	netplanDir          = "/etc/netplan"
	netplanRunDir       = "/run/NetworkManager/system-connections"
	eapIdentityMaxBytes = 255
)

// MsgIdentityUnread is the reason a wpa_eap profile is skipped in a pass (plan M22 decision 109 point 4).
const MsgIdentityUnread = "the user's identity could not be read"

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
// removes only the files its record lists and never touches another connection. It brings up only its own active
// WireGuard connections whose keyfile it rewrote (decision 99); its guard (network_guard.go) takes its own WireGuard
// connections down while they cut the device off from the server.
type Network struct {
	Sys System
	// EncryptionKey returns the device's private encryption key, which opens the bundle's secrets; nil: every secret
	// is unreadable.
	EncryptionKey func() ([]byte, error)
	// NewKey creates a WireGuard private key; nil: a random X25519 key.
	NewKey func() (*ecdh.PrivateKey, error)
	// Now is the clock of the reactivation retries and of the guard; nil: time.Now.
	Now func() time.Time
	// Events receives the guard's network.profile_* events; nil: none.
	Events *Events

	// guardFailures counts the failed check-ins in a row with a watched connection active; memory only (decision 62
	// persists the series and decision 101 the connections taken down for a probe).
	guardFailures int
}

func (n *Network) now() time.Time {
	if n.Now == nil {
		return time.Now()
	}
	return n.Now()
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
	// PendingCAUpdate and PendingReload are set before a certificate or a keyfile is written or removed and cleared
	// only after update-ca-certificates or nmcli connection reload succeeded, so that a failed run is retried.
	PendingCAUpdate bool `json:"pending_update_ca_certificates,omitempty"`
	PendingReload   bool `json:"pending_connection_reload,omitempty"`
	// Guard is the state of the WireGuard guard (plan M22 decision 62).
	Guard networkGuard `json:"guard,omitzero"`
	// EAPIdentity is the user's identity of a wpa_eap profile, by profile ID (plan M22 decision 109): personal data,
	// never logged or reported.
	EAPIdentity map[string]string `json:"eap_identity,omitempty"`
}

// MsgRecordPathRefused: the record names a file outside the reconciler's directories or a key that is not a profile
// ID; the entry is dropped from the record and the file is not touched.
const MsgRecordPathRefused = "record_path_refused"

// sanitize drops the entries of rec that the reconciler could not have written and returns one problem per entry: a
// file outside its directories or with a name of another form, a WireGuard key or a user's identity not named by a
// canonical profile ID, an identity that is not valid. The problem never carries the identity.
func sanitize(rec networkRecord) []string {
	var problems []string
	for _, path := range slices.Sorted(maps.Keys(rec.Files)) {
		dir, base := filepath.Split(path)
		ok := filepath.Clean(path) == path
		switch rec.Files[path].Kind {
		case networkKindCA:
			ok = ok && dir == NetworkCADir+"/" && strings.HasPrefix(base, "net-") && strings.HasSuffix(base, ".crt")
		case networkKindWiFi, networkKindWireGuard:
			ok = ok && dir == NetworkConnectionsDir+"/" && strings.HasPrefix(base, "paddock-") && strings.HasSuffix(base, ".nmconnection")
		default:
			ok = false
		}
		if !ok {
			delete(rec.Files, path)
			problems = append(problems, MsgRecordPathRefused+": "+path)
		}
	}
	for _, id := range slices.Sorted(maps.Keys(rec.WireGuard)) {
		if !canonicalUUID(id) {
			delete(rec.WireGuard, id)
			problems = append(problems, MsgRecordPathRefused+": wireguard "+id)
		}
	}
	for _, id := range slices.Sorted(maps.Keys(rec.EAPIdentity)) {
		if !canonicalUUID(id) || !validIdentity(rec.EAPIdentity[id]) {
			delete(rec.EAPIdentity, id)
			problems = append(problems, MsgRecordPathRefused+": eap_identity "+id)
		}
	}
	return problems
}

type networkFile struct {
	ProfileID string `json:"profile_id"`
	Kind      string `json:"kind"`
	SHA256    string `json:"sha256"`
}

type wireGuardRecord struct {
	KeyEpoch  int64  `json:"key_epoch"`
	PublicKey string `json:"public_key"`
	// ReactivateNotBefore is set while the profile's active connection has to be brought up with its rewritten
	// keyfile, and ReactivateAttempts counts the failed attempts (plan M22 decision 99).
	ReactivateAttempts  int        `json:"reactivate_attempts,omitempty"`
	ReactivateNotBefore *time.Time `json:"reactivate_not_before,omitempty"`
	// ReactivateLeftDown records that the agent's own failed up left the connection down, so that a retry brings it
	// up although it is not active (decision 99 point 5).
	ReactivateLeftDown bool `json:"reactivate_left_down,omitempty"`
}

// MsgReactivateFailed: the active connection of a WireGuard profile whose keyfile was rewritten could not be brought
// up with the new file (plan M22 decision 99).
const MsgReactivateFailed = "reactivate_failed"

// reactivateBackoff is the wait after the first, second and third failed reactivation; the fourth ends the attempts.
var reactivateBackoff = []time.Duration{60 * time.Second, 300 * time.Second, 900 * time.Second}

// reactivateDue reports whether a reactivation waiting until notBefore is due at now; a time more than the longest
// wait ahead was set by a clock that was ahead and is due at once (plan M22 decision 101 point 3).
func reactivateDue(notBefore, now time.Time) bool {
	return !now.Before(notBefore) || notBefore.Sub(now) > reactivateBackoff[len(reactivateBackoff)-1]
}

// errNetworkRecord fails the resource without any change: without its record the reconciler cannot tell its own
// files from others.
var errNetworkRecord = errors.New("network record unreadable")

func (n *Network) loadRecord() (networkRecord, bool, error) {
	data, _, err := n.Sys.ReadFile(NetworkRecord)
	if errors.Is(err, fs.ErrNotExist) {
		return networkRecord{Files: map[string]networkFile{}, WireGuard: map[string]wireGuardRecord{}, EAPIdentity: map[string]string{}}, false, nil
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
	if rec.EAPIdentity == nil {
		rec.EAPIdentity = map[string]string{}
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

// Residue reports whether files or keys of an earlier network section are on the device, or a command or a
// reactivation is still pending: a removed CA stays trusted until update-ca-certificates succeeded.
func (n *Network) Residue() bool {
	rec, found, err := n.loadRecord()
	return found && (err != nil || len(rec.Files) > 0 || len(rec.WireGuard) > 0 || rec.PendingCAUpdate || rec.PendingReload)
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
// bundleSHA256 is, for a WireGuard keyfile, the SHA-256 of the keyfile as the bundle asks for it, also while the guard
// holds it with autoconnect=false.
type wantFile struct {
	data         []byte
	mode         fs.FileMode
	profileID    string
	kind         string
	bundleSHA256 string
}

// networkWant is the desired state of the section: the files to have, the profiles held as they are with their
// reasons, and the private keys of the WireGuard profiles.
type networkWant struct {
	files    map[string]wantFile
	held     map[string]bool
	conflict map[string]bool
	problems []string
}

// hold keeps the files of a profile as they are and records why.
func (w *networkWant) hold(profileID, msg string) {
	w.held[profileID] = true
	if msg == MsgNameConflict {
		w.conflict[profileID] = true
	}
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
// profile without one gets a file with nil data when its keyfile is due. Every hold is decided before anything is
// rendered, so that no entry is written next to a held one it depends on.
func (n *Network) desired(s networkSpec, rec networkRecord, missingCA []string, keys map[string][]byte) networkWant {
	now := n.now()
	w := networkWant{files: map[string]wantFile{}, held: map[string]bool{}, conflict: map[string]bool{}}
	sec := &secrets{n: n, b: bundle.Bundle{DeviceID: s.DeviceID, Secrets: s.Secrets}}
	for _, id := range missingCA {
		w.hold(id, MsgCACertificateMissing)
	}
	psks := map[string][]byte{}
	for _, wifi := range s.Network.WiFi {
		if w.held[wifi.ID] || wifi.PSKSecretID == "" {
			continue
		}
		v, msg := openValue(sec, wifi.PSKSecretID, validPSK)
		if msg != "" {
			w.hold(wifi.ID, msg)
			continue
		}
		psks[wifi.ID] = v
	}
	preshared := map[string][]byte{}
	for _, g := range s.Network.WireGuard {
		if g.Address == "" || g.Peer.PresharedKeySecretID == "" {
			continue
		}
		v, msg := openValue(sec, g.Peer.PresharedKeySecretID, func(v []byte) bool { return bundle.ValidWireGuardKey(string(v)) })
		if msg != "" {
			w.hold(g.ID, msg)
			continue
		}
		preshared[g.ID] = v
	}

	// Every entry claims the files and the interface it would get, and a held entry also the files it has (a rename
	// while held must not hand them to another entry) and, for wpa_eap, the certificate it keeps (decisions 89 and
	// 94). Two claims on one name hold every claimant.
	claims := map[string][]string{}
	claim := func(name, id string) {
		if !slices.Contains(claims[name], id) {
			claims[name] = append(claims[name], id)
		}
	}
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
	keptCA := map[string]bool{}
	for _, wifi := range s.Network.WiFi {
		if w.held[wifi.ID] && wifi.EAP != nil {
			keptCA[wifi.EAP.CACertificateID] = true
		}
	}
	for _, path := range slices.Sorted(maps.Keys(rec.Files)) {
		if f := rec.Files[path]; w.held[f.ProfileID] || (f.Kind == networkKindCA && keptCA[f.ProfileID]) {
			claim(path, f.ProfileID)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(claims)) {
		if ids := claims[name]; len(ids) > 1 {
			for _, id := range ids {
				w.hold(id, MsgNameConflict)
			}
		}
	}
	for _, wifi := range s.Network.WiFi {
		if !w.held[wifi.ID] && wifi.EAP != nil && w.held[wifi.EAP.CACertificateID] {
			w.hold(wifi.ID, MsgNameConflict)
		}
	}

	cas := map[string]bundle.NetworkCA{}
	for _, c := range s.Network.CACertificates {
		cas[c.ID] = c
		if w.held[c.ID] {
			continue
		}
		pem := c.PEM
		if !strings.HasSuffix(pem, "\n") {
			pem += "\n"
		}
		w.files[caPath(c.Name)] = wantFile{data: []byte(pem), mode: 0o644, profileID: c.ID, kind: networkKindCA}
	}
	for _, wifi := range s.Network.WiFi {
		if w.held[wifi.ID] {
			continue
		}
		ca := ""
		if wifi.EAP != nil {
			ca = caPath(cas[wifi.EAP.CACertificateID].Name)
		}
		w.files[keyfilePath(wifi.Name)] = wantFile{data: renderWiFi(s.DeviceID, wifi, psks[wifi.ID], ca, rec.EAPIdentity[wifi.ID]), mode: 0o600, profileID: wifi.ID,
			kind: networkKindWiFi}
	}
	for _, g := range s.Network.WireGuard {
		if g.Address == "" || w.held[g.ID] {
			continue
		}
		f := wantFile{mode: 0o600, profileID: g.ID, kind: networkKindWireGuard}
		if priv := keys[g.ID]; priv != nil {
			f.data = renderWireGuard(s.DeviceID, g, priv, preshared[g.ID])
			sum := sha256.Sum256(f.data)
			f.bundleSHA256 = hex.EncodeToString(sum[:])
			// A held connection must not connect by itself before its hold ends (decision 61).
			if rec.guardHolding(g.ID, now) {
				held := g
				held.Autoconnect = false
				f.data = renderWireGuard(s.DeviceID, held, priv, preshared[g.ID])
			}
		}
		w.files[keyfilePath(g.Name)] = f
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

// eapIdentityUnset is the identity of every wpa_eap keyfile: NetworkManager refuses a PEAP or TTLS connection
// without 802-1x.identity, and the user replaces the placeholder once (plan M22 decision 105).
const eapIdentityUnset = "username-not-set"

// validIdentity reports whether v can be a user's identity in a keyfile (plan M22 decision 109 point 3): 1 to 255
// bytes of UTF-8 without control characters, and not the placeholder.
func validIdentity(v string) bool {
	return v != "" && len(v) <= eapIdentityMaxBytes && utf8.ValidString(v) && v != eapIdentityUnset &&
		!strings.ContainsFunc(v, func(r rune) bool { return r < 0x20 || r == 0x7f })
}

// renderWiFi renders the keyfile of a Wi-Fi profile (plan M22 §6.5); caCert is the CA file of a wpa_eap profile and
// identity the user's identity of it, "" for the placeholder (decisions 105 and 109).
func renderWiFi(deviceID string, w bundle.NetworkWiFi, psk []byte, caCert, identity string) []byte {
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
		if identity == "" {
			identity = eapIdentityUnset
		}
		b.WriteString("identity=" + kfString(identity) + "\n")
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

// moved finds, by profile ID, the netplan copies of the Wi-Fi and WireGuard profiles that have a keyfile in w or in
// rec (plan M22 decision 108). It runs no command: a pass on a device without a copy stays free of calls.
func (n *Network) moved(deviceID string, rec networkRecord, w networkWant) map[string][]string {
	ids := map[string]bool{}
	for _, f := range w.files {
		if f.kind != networkKindCA {
			ids[f.profileID] = true
		}
	}
	for _, f := range rec.Files {
		if f.Kind != networkKindCA {
			ids[f.ProfileID] = true
		}
	}
	if len(ids) == 0 {
		return nil
	}
	runNames, _ := n.Sys.ReadDir(netplanRunDir) // a missing directory: nothing moved
	out := map[string][]string{}
	for _, id := range slices.Sorted(maps.Keys(ids)) {
		u := connectionUUID(deviceID, id)
		var files []string
		yaml := netplanDir + "/90-NM-" + u + ".yaml"
		if _, _, err := n.Sys.ReadFile(yaml); !errors.Is(err, fs.ErrNotExist) {
			files = append(files, yaml)
		}
		for _, name := range runNames {
			// The two netplan-NM-<uuid> forms are those of a Wi-Fi connection and of other types; a WireGuard connection is
			// rendered as netplan-<interface name>.nmconnection, which NetworkManager drops on the reload after its YAML
			// file is removed (plan M22 decision 127).
			if name == "netplan-NM-"+u+".nmconnection" ||
				(strings.HasPrefix(name, "netplan-NM-"+u+"-") && strings.HasSuffix(name, ".nmconnection")) {
				files = append(files, netplanRunDir+"/"+name)
			}
		}
		if files != nil {
			out[id] = files
		}
	}
	return out
}

// removeCopy removes the files of a netplan copy; a missing file is not an error (plan M22 decision 110).
func (n *Network) removeCopy(files []string) error {
	var errs []error
	for _, path := range files {
		if err := n.Sys.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, fmt.Errorf("network %s: %w", path, err))
		}
	}
	return errors.Join(errs...)
}

// connectionName is the connection ID of a keyfile path, paddock-<name>.
func connectionName(path string) string {
	return strings.TrimSuffix(filepath.Base(path), ".nmconnection")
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
	for _, p := range sanitize(rec) {
		out = append(out, "network drop "+strings.TrimPrefix(p, MsgRecordPathRefused+": "))
	}
	keys := n.currentKeys(s, rec)
	w := n.desired(s, rec, missing, keys)
	for _, g := range s.Network.WireGuard {
		if keys[g.ID] == nil && !w.held[g.ID] {
			out = append(out, "network key "+g.ID)
		}
	}
	prior := map[string]bool{}
	for _, f := range rec.Files {
		if f.Kind == networkKindWireGuard {
			prior[f.ProfileID] = true
		}
	}
	mv := n.moved(s.DeviceID, rec, w)
	reactivate := map[string]bool{}
	var takeBack []string
	for _, path := range slices.Sorted(maps.Keys(w.files)) {
		f := w.files[path]
		wanted := n.fileIsWanted(path, f)
		if !wanted {
			out = append(out, "network write "+path)
		}
		if mv[f.profileID] != nil {
			takeBack = append(takeBack, "network take back "+connectionName(path))
		}
		if !wanted || mv[f.profileID] != nil {
			// Plan reads no connection state: a rewritten or taken back WireGuard keyfile would be reactivated if its
			// connection is active (decisions 99 point 9 and 110 point 4).
			reactivate[f.profileID] = f.kind == networkKindWireGuard && prior[f.profileID] && !rec.guardSuppresses(f.profileID, n.now())
		}
	}
	now := n.now()
	for id, r := range rec.WireGuard {
		if r.ReactivateNotBefore != nil && reactivateDue(*r.ReactivateNotBefore, now) && !rec.guardSuppresses(id, now) {
			reactivate[id] = true
		}
	}
	inWant := map[string]bool{}
	for _, f := range w.files {
		inWant[f.profileID] = true
	}
	for _, path := range stale(s, rec, w) {
		out = append(out, "network remove "+path)
		if f := rec.Files[path]; f.Kind != networkKindCA && !inWant[f.ProfileID] && mv[f.ProfileID] != nil {
			takeBack = append(takeBack, "network take back "+connectionName(path))
		}
	}
	out = append(out, takeBack...)
	for _, g := range s.Network.WireGuard {
		if reactivate[g.ID] {
			out = append(out, "reactivate connection paddock-"+g.Name)
		}
	}
	for _, id := range staleKeys(s, rec) {
		out = append(out, "network remove "+wireGuardKeyPath(id))
	}
	if rec.PendingReload {
		out = append(out, "network nmcli connection reload")
	}
	if rec.PendingCAUpdate {
		out = append(out, "network update-ca-certificates")
	}
	if len(out) == 0 {
		return nil, problemsErr(w.problems)
	}
	return out, nil
}

// Apply implements Reconciler: keys, certificates and keyfiles, then update-ca-certificates and nmcli connection
// reload, then the reactivation of active WireGuard connections whose keyfile was rewritten (decision 99). A held
// profile keeps its files and fails the resource after everything else was applied.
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
	now := n.now()
	changed := false
	var errs []error
	for _, p := range sanitize(rec) {
		errs = append(errs, errors.New(p))
	}
	// The active connections are read once, before the first write (decision 99 point 1): only a connection that was
	// active before the pass is reactivated, and only a recorded WireGuard connection is ever brought down.
	prior := map[string]bool{}
	for _, f := range rec.Files {
		if f.Kind == networkKindWireGuard {
			prior[f.ProfileID] = true
		}
	}
	keys := n.currentKeys(s, rec)
	// A held profile keeps its key as it is, also a missing or replaced one (decision 92): a new key would stop the
	// keyfile it keeps from working.
	w0 := n.desired(s, rec, missing, keys)
	held := w0.held
	mv := n.moved(s.DeviceID, rec, w0)
	// The user's identity is read before anything is written, so that it is never overwritten unread; a profile whose
	// identity cannot be read is skipped in this pass (decision 109 point 4). Neither the value nor the output of
	// nmcli enters an error.
	unread := map[string]bool{}
	for _, wifi := range s.Network.WiFi {
		path := keyfilePath(wifi.Name)
		if wifi.Security != bundle.WiFiSecurityEAP || held[wifi.ID] || (mv[wifi.ID] == nil && n.fileIsWanted(path, w0.files[path])) {
			continue
		}
		out, exit, err := n.Sys.Nmcli(ctx, "--escape", "no", "-g", "802-1x.identity", "connection", "show", "uuid",
			connectionUUID(s.DeviceID, wifi.ID))
		switch {
		case err == nil && exit == 0:
			if v := strings.TrimSuffix(out, "\n"); validIdentity(v) {
				rec.EAPIdentity[wifi.ID] = v
			}
		case err == nil && exit == 10:
			// No such connection yet: the first apply of the profile keeps the recorded state.
		default:
			unread[wifi.ID] = true
			errs = append(errs, fmt.Errorf("network %s: %s", path, MsgIdentityUnread))
		}
	}
	needList := false
	for _, g := range s.Network.WireGuard {
		needList = needList || (keys[g.ID] == nil && !held[g.ID] && prior[g.ID])
	}
	for path, f := range w0.files {
		needList = needList || (f.kind == networkKindWireGuard && prior[f.profileID] && (mv[f.profileID] != nil || !n.fileIsWanted(path, f)))
	}
	for _, path := range stale(s, rec, w0) {
		needList = needList || rec.Files[path].Kind == networkKindWireGuard
	}
	var active []string
	activeKnown := false
	if needList {
		out, exit, err := n.Sys.Nmcli(ctx, "-t", "-f", "UUID", "connection", "show", "--active")
		if err != nil || exit != 0 {
			errs = append(errs, fmt.Errorf("nmcli active connections: exit %d: %v", exit, err))
		} else {
			active, activeKnown = strings.Fields(out), true
		}
	}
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
	if n.guardApply(s, &rec, w) {
		w = n.desired(s, rec, missing, keys)
	}
	var writes, takeBack []string
	for _, path := range slices.Sorted(maps.Keys(w.files)) {
		f := w.files[path]
		if unread[f.profileID] {
			continue
		}
		if f.data != nil && !n.fileIsWanted(path, f) {
			writes = append(writes, path)
		}
		if mv[f.profileID] != nil {
			takeBack = append(takeBack, path)
		}
	}
	for _, path := range writes {
		f := w.files[path]
		sum := sha256.Sum256(f.data)
		rec.Files[path] = networkFile{ProfileID: f.profileID, Kind: f.kind, SHA256: hex.EncodeToString(sum[:])}
	}
	// Removing the netplan copy of a WireGuard profile counts as a rewrite of its keyfile (decision 110 point 4).
	for _, path := range slices.Compact(slices.Sorted(slices.Values(append(slices.Clone(writes), takeBack...)))) {
		f := w.files[path]
		// Without the first list the second one, after the reload, decides alone (activeKnown false).
		if f.kind == networkKindWireGuard && prior[f.profileID] && !rec.guardSuppresses(f.profileID, now) &&
			(!activeKnown || slices.Contains(active, connectionUUID(s.DeviceID, f.profileID))) {
			r := rec.WireGuard[f.profileID]
			r.ReactivateAttempts, r.ReactivateNotBefore, r.ReactivateLeftDown = 0, &now, false
			rec.WireGuard[f.profileID] = r
		}
	}
	// Decision 99 point 6: a profile that left the bundle, lost its address, is held for name_conflict or has an open
	// guard series is never brought up and its reactivation is never reported.
	inBundle := map[string]bundle.NetworkWireGuard{}
	for _, g := range s.Network.WireGuard {
		inBundle[g.ID] = g
	}
	for id, r := range rec.WireGuard {
		if g, ok := inBundle[id]; r.ReactivateNotBefore != nil && (!ok || g.Address == "" || w.conflict[id] || rec.guardSuppresses(id, now)) {
			rec.WireGuard[id] = clearReactivation(r)
		}
	}
	// A skipped profile keeps every file it has, also the old keyfile of a rename: removing it would delete the
	// connection whose identity was not read (decision 109 point 4).
	gone := slices.DeleteFunc(stale(s, rec, w), func(path string) bool { return unread[rec.Files[path].ProfileID] })
	for _, path := range append(slices.Clone(writes), gone...) {
		if rec.Files[path].Kind == networkKindCA {
			rec.PendingCAUpdate = true
		} else {
			rec.PendingReload = true
		}
	}
	rec.PendingReload = rec.PendingReload || len(takeBack) > 0
	// The record lists a file, the command it needs and a due reactivation before the file is written, so that the
	// file is always known as Paddock's and the commands are completed after a failure or a crash.
	if err := n.saveRecord(rec, &saved); err != nil {
		return errorResult(r.ID, err)
	}
	// The guard's events of this pass follow the save that holds their series change (decision 101 point 4).
	n.flushPending(ctx, &rec, &saved)
	write := func(kind string) {
		for _, path := range writes {
			if f := w.files[path]; (f.kind == networkKindCA) == (kind == networkKindCA) {
				if err := n.Sys.WriteFileAtomic(path, f.data, f.mode, 0, 0); err != nil {
					errs = append(errs, fmt.Errorf("network %s: %w", path, err))
					// The keyfile did not change, so the connection is not due (decision 99 point 1); a pending
					// state kept here would restart the tunnel on every pass.
					if r, ok := rec.WireGuard[f.profileID]; ok && f.kind == networkKindWireGuard {
						rec.WireGuard[f.profileID] = clearReactivation(r)
					}
					continue
				}
				changed = true
			}
		}
	}
	write(networkKindCA)
	write(networkKindWiFi)
	// The copy is removed only once Paddock's keyfile is as wanted, so that the connection always has a working form
	// (decision 110 point 1); a failed take-back keeps the reload pending and leaves a WireGuard connection as it is.
	takeBackFailed := false
	for _, path := range takeBack {
		f := w.files[path]
		done := false
		if n.fileIsWanted(path, f) {
			if err := n.removeCopy(mv[f.profileID]); err != nil {
				errs = append(errs, err)
				takeBackFailed = true
			} else {
				changed, done = true, true
			}
		}
		// NetworkManager still runs the connection from its copy, so an up would only restart it.
		if r, ok := rec.WireGuard[f.profileID]; ok && !done && f.kind == networkKindWireGuard {
			rec.WireGuard[f.profileID] = clearReactivation(r)
		}
	}
	removed, err := n.removeConnections(ctx, s.DeviceID, rec, gone, w, mv, active, activeKnown)
	if err != nil {
		errs = append(errs, err)
	}
	changed = changed || removed
	reloadFailed := false
	if rec.PendingReload {
		changed = true
		if out, exit, err := n.Sys.Nmcli(ctx, "connection", "reload"); err != nil || exit != 0 {
			errs = append(errs, fmt.Errorf("nmcli connection reload: exit %d: %s %v", exit, lastLine(out), err))
			reloadFailed = true
		} else {
			rec.PendingReload = takeBackFailed
		}
	}
	if !reloadFailed {
		if done, err := n.reactivate(ctx, s.DeviceID, rec, now); err != nil {
			errs = append(errs, err)
		} else if done {
			changed = true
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
		changed = true
	}
	if rec.PendingCAUpdate {
		changed = true
		if out, exit, err := n.Sys.UpdateCACertificates(ctx); err != nil || exit != 0 {
			errs = append(errs, fmt.Errorf("update-ca-certificates: exit %d: %s %v", exit, lastLine(out), err))
		} else {
			rec.PendingCAUpdate = false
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
	// The user's identity of a profile leaves the record with the last keyfile of the profile (decision 109 point 1).
	keep := map[string]bool{}
	for _, f := range rec.Files {
		keep[f.ProfileID] = true
	}
	for _, f := range w.files {
		keep[f.profileID] = true
	}
	maps.DeleteFunc(rec.EAPIdentity, func(id, _ string) bool { return !keep[id] })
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

// clearReactivation ends the pending reactivation of r.
func clearReactivation(r wireGuardRecord) wireGuardRecord {
	r.ReactivateAttempts, r.ReactivateNotBefore, r.ReactivateLeftDown = 0, nil, false
	return r
}

// reactivate brings up, with its new keyfile, every WireGuard connection whose reactivation is due (decision 99):
// `nmcli --wait 30 connection up uuid`, never a down. The active connections are read again after the reload; the
// first rule that matches decides: the connection is active → up; it is not and the agent's own failed up left it
// down → up; otherwise the user or NetworkManager ended it, and the pending state is cleared without an up. A failure
// is retried after 60, 300 and 900 seconds; the fourth ends the attempts. done reports a successful up or a cleared
// state.
func (n *Network) reactivate(ctx context.Context, deviceID string, rec networkRecord, now time.Time) (done bool, err error) {
	var errs []error
	list := func() ([]string, error) {
		out, exit, err := n.Sys.Nmcli(ctx, "-t", "-f", "UUID", "connection", "show", "--active")
		if err != nil || exit != 0 {
			return nil, fmt.Errorf("nmcli active connections: exit %d: %v", exit, err)
		}
		return strings.Fields(out), nil
	}
	var active []string
	listed := false
	for _, id := range slices.Sorted(maps.Keys(rec.WireGuard)) {
		r := rec.WireGuard[id]
		if r.ReactivateNotBefore == nil {
			continue
		}
		if !reactivateDue(*r.ReactivateNotBefore, now) {
			errs = append(errs, errors.New(MsgReactivateFailed+": "+id))
			continue
		}
		if !listed {
			l, err := list()
			if err != nil {
				return done, errors.Join(append(errs, err)...)
			}
			active, listed = l, true
		}
		u := connectionUUID(deviceID, id)
		if !slices.Contains(active, u) && !r.ReactivateLeftDown {
			r.ReactivateAttempts, r.ReactivateNotBefore, r.ReactivateLeftDown = 0, nil, false
			rec.WireGuard[id], done = r, true
			continue
		}
		if _, exit, cerr := n.Sys.Nmcli(ctx, "--wait", "30", "connection", "up", "uuid", u); cerr == nil && exit == 0 {
			r.ReactivateAttempts, r.ReactivateNotBefore, r.ReactivateLeftDown = 0, nil, false
			done = true
		} else {
			errs = append(errs, errors.New(MsgReactivateFailed+": "+id))
			// Whether the failed replacement itself left the connection down decides whether a retry may bring it
			// up although it is not active then.
			after, lerr := list()
			if lerr != nil {
				errs = append(errs, lerr)
			}
			r.ReactivateLeftDown = lerr == nil && !slices.Contains(after, u)
			r.ReactivateAttempts++
			if r.ReactivateAttempts > len(reactivateBackoff) {
				r.ReactivateAttempts, r.ReactivateNotBefore, r.ReactivateLeftDown = 0, nil, false
			} else {
				next := now.Add(reactivateBackoff[r.ReactivateAttempts-1])
				r.ReactivateNotBefore = &next
			}
		}
		rec.WireGuard[id] = r
	}
	return done, errors.Join(errs...)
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
	r := rec.WireGuard[g.ID]
	r.KeyEpoch, r.PublicKey = g.KeyEpoch, base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
	rec.WireGuard[g.ID] = r
	return priv, nil
}

// removeConnections removes the stale keyfiles of gone and, for a profile that left the desired state, its netplan
// copy mv (decision 110 point 3). An active WireGuard connection is brought down first, by the UUID Paddock gave it,
// unless its profile only moved to another keyfile (a rename): that connection is reactivated instead (decision 99).
// A keyfile whose connection could not be brought down, or whose copy could not be removed, stays for the next pass.
func (n *Network) removeConnections(ctx context.Context, deviceID string, rec networkRecord, gone []string, w networkWant,
	mv map[string][]string, active []string, activeKnown bool) (removed bool, err error) {
	renamed, inWant := map[string]bool{}, map[string]bool{}
	for _, f := range w.files {
		inWant[f.profileID] = true
		if f.kind == networkKindWireGuard {
			renamed[f.profileID] = true
		}
	}
	var errs []error
	for _, path := range gone {
		f := rec.Files[path]
		if f.Kind == networkKindCA {
			continue
		}
		if f.Kind == networkKindWireGuard && !renamed[f.ProfileID] {
			if !activeKnown {
				errs = append(errs, fmt.Errorf("network %s: the active connections are unknown", path))
				continue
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
		if !inWant[f.ProfileID] {
			if err := n.removeCopy(mv[f.ProfileID]); err != nil {
				errs = append(errs, err)
				continue
			}
		}
		delete(rec.Files, path)
		removed = true
	}
	return removed, errors.Join(errs...)
}
