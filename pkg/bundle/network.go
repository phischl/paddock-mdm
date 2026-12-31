package bundle

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"unicode"
)

// Network is the network section (plan M22 §6.1, ADR 0063 decision 5, ADR 0066 decision 2): CA certificates, Wi-Fi and
// WireGuard profiles, each list sorted by ID. Agents that do not know the section ignore it; the compiler renders it
// only for agents that read the secrets list (plan M22 decision 29).
type Network struct {
	CACertificates []NetworkCA        `json:"ca_certificates,omitempty"`
	WiFi           []NetworkWiFi      `json:"wifi,omitempty"`
	WireGuard      []NetworkWireGuard `json:"wireguard,omitempty"`
}

// NetworkCA is a CA certificate the device trusts and an EAP profile may name.
type NetworkCA struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	PEM  string `json:"pem"`
}

// Wi-Fi security modes.
const (
	WiFiSecurityPSK = "wpa_psk"
	WiFiSecurityEAP = "wpa_eap"
)

// NetworkWiFi is a Wi-Fi profile. A wpa_psk profile names its passphrase as a configuration secret; a wpa_eap profile
// carries no credential: each user enters their own.
type NetworkWiFi struct {
	ID          string      `json:"id"`
	Name        string      `json:"name"`
	SSID        string      `json:"ssid"`
	Hidden      bool        `json:"hidden"`
	Autoconnect bool        `json:"autoconnect"`
	Security    string      `json:"security"`
	PSKSecretID string      `json:"psk_secret_id,omitempty"`
	EAP         *NetworkEAP `json:"eap,omitempty"`
}

// EAP methods of a wpa_eap profile.
const (
	EAPMethodPEAP = "peap"
	EAPMethodTTLS = "ttls"
)

// NetworkEAP are the WPA-Enterprise settings of a Wi-Fi profile; CACertificateID names a CA of the same section.
type NetworkEAP struct {
	Method            string `json:"method"`
	CACertificateID   string `json:"ca_certificate_id"`
	DomainSuffixMatch string `json:"domain_suffix_match"`
	AnonymousIdentity string `json:"anonymous_identity,omitempty"`
}

// NetworkWireGuard is a WireGuard profile. The device creates its own key pair; KeyEpoch (>= 1) changes when the
// server wants a new key, and Address is "" while the server holds no key of the device (ADR 0066 decisions 1 to 3).
type NetworkWireGuard struct {
	ID          string               `json:"id"`
	Name        string               `json:"name"`
	Autoconnect bool                 `json:"autoconnect"`
	Address     string               `json:"address"`
	KeyEpoch    int64                `json:"key_epoch"`
	DNS         []string             `json:"dns,omitempty"`
	Peer        NetworkWireGuardPeer `json:"peer"`
}

// NetworkWireGuardPeer is the gateway of a WireGuard profile.
type NetworkWireGuardPeer struct {
	PublicKey            string   `json:"public_key"`
	Endpoint             string   `json:"endpoint"`
	AllowedIPs           []string `json:"allowed_ips"`
	PersistentKeepalive  int      `json:"persistent_keepalive,omitempty"`
	PresharedKeySecretID string   `json:"preshared_key_secret_id,omitempty"`
}

// Limits of the network section (plan M22 decision 27).
const (
	MaxSSIDBytes              = 32
	MaxWireGuardAllowedIPs    = 32
	MaxWireGuardDNS           = 8
	MaxPersistentKeepalive    = 600
	MaxAnonymousIdentityRunes = 128
	MaxDNSNameLength          = 253
	// MaxCAPEMBytes bounds one CA certificate in PEM form.
	MaxCAPEMBytes = 16 << 10
)

var (
	networkName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	dnsName     = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)
)

// ValidNetworkName reports whether name is a valid profile name: lower-case letters, digits and hyphens, 1 to 63
// characters, starting with a letter or digit. The agent derives connection and file names from it.
func ValidNetworkName(name string) bool { return networkName.MatchString(name) }

// ValidDNSName reports whether s is a DNS name of at most 253 characters.
func ValidDNSName(s string) bool { return len(s) <= MaxDNSNameLength && dnsName.MatchString(s) }

// ValidWireGuardKey reports whether s is the standard base64 of a 32-byte key.
func ValidWireGuardKey(s string) bool {
	raw, err := base64.StdEncoding.Strict().DecodeString(s)
	return err == nil && len(raw) == 32
}

// ValidateEndpoint checks a WireGuard endpoint: host:port with a DNS name or an IP address and a port of 1 to 65535.
func ValidateEndpoint(s string) error {
	// The agent writes the endpoint into a NetworkManager keyfile: a control character or a space could end the value
	// there (PDK-1188 review 3).
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] == 0x7f {
			return errors.New("endpoint must not contain spaces or control characters")
		}
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return errors.New("endpoint must be host:port")
	}
	if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 || strconv.Itoa(p) != port {
		return errors.New("endpoint port must be 1 to 65535")
	}
	if a, err := netip.ParseAddr(host); err == nil && a.Zone() != "" {
		return errors.New("endpoint host must not carry an IPv6 zone")
	} else if err != nil && !ValidDNSName(host) {
		return errors.New("endpoint host must be a DNS name or an IP address")
	}
	return nil
}

// ValidateAllowedIPs checks the allowed IPs of a WireGuard peer: 1 to 32 IPv4 CIDRs in network form. The tunnel is
// IPv4 only, so an IPv6 CIDR could never be routed through it (plan M22 decision 97).
func ValidateAllowedIPs(ips []string) error {
	if len(ips) < 1 || len(ips) > MaxWireGuardAllowedIPs {
		return fmt.Errorf("allowed_ips must list 1 to %d CIDRs", MaxWireGuardAllowedIPs)
	}
	for _, s := range ips {
		p, err := netip.ParsePrefix(s)
		if err != nil || p != p.Masked() || !p.Addr().Is4() {
			return fmt.Errorf("allowed_ips: %q is not an IPv4 CIDR in network form", s)
		}
	}
	return nil
}

// WireGuardInterfaceName returns "wg-" and the first 8 hex digits of the SHA-256 of the canonical profile ID (plan M22
// decision 94): a UUID v7's leading digits are a timestamp that two profiles created close together share.
func WireGuardInterfaceName(profileID string) string {
	sum := sha256.Sum256([]byte(profileID))
	return "wg-" + hex.EncodeToString(sum[:4])
}

// DefaultRoute reports whether allowed IPs together route every IPv4 or every IPv6 address through the tunnel: 0.0.0.0/0
// or ::/0, and also any set that covers the whole family, such as 0.0.0.0/1 with 128.0.0.0/1 (design contract point 8:
// a profile that connects by itself must never take the device's whole traffic, PDK-1187 review 1).
func DefaultRoute(ips []string) bool {
	var prefixes []netip.Prefix
	for _, s := range ips {
		if p, err := netip.ParsePrefix(s); err == nil {
			prefixes = append(prefixes, p.Masked())
		}
	}
	return covers(netip.PrefixFrom(netip.IPv4Unspecified(), 0), prefixes) ||
		covers(netip.PrefixFrom(netip.IPv6Unspecified(), 0), prefixes)
}

// covers reports whether the prefixes together contain every address of p. It splits p in halves only where a prefix
// overlaps it, so the work is bounded by the number of prefixes times the address length.
func covers(p netip.Prefix, prefixes []netip.Prefix) bool {
	overlaps := false
	for _, q := range prefixes {
		if q.Addr().Is4() != p.Addr().Is4() || !q.Overlaps(p) {
			continue
		}
		if q.Bits() <= p.Bits() {
			return true
		}
		overlaps = true
	}
	if !overlaps || p.Bits() == p.Addr().BitLen() {
		return false
	}
	low := netip.PrefixFrom(p.Addr(), p.Bits()+1)
	return covers(low, prefixes) && covers(netip.PrefixFrom(upperHalf(p), p.Bits()+1), prefixes)
}

// upperHalf is the first address of the upper half of p: p's address with bit p.Bits() set.
func upperHalf(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	b[p.Bits()/8] |= 0x80 >> (p.Bits() % 8)
	a, _ := netip.AddrFromSlice(b)
	return a
}

// ParseCACertificate parses exactly one PEM certificate block without other content and requires a CA certificate
// (basic constraints with CA set).
func ParseCACertificate(text string) (*x509.Certificate, error) {
	if len(text) > MaxCAPEMBytes {
		return nil, fmt.Errorf("pem must be at most %d bytes", MaxCAPEMBytes)
	}
	block, rest := pem.Decode([]byte(text))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("pem must be one PEM certificate")
	}
	for _, r := range string(rest) {
		if !unicode.IsSpace(r) {
			return nil, errors.New("pem must be exactly one certificate")
		}
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, errors.New("pem is not a valid X.509 certificate")
	}
	if !cert.BasicConstraintsValid || !cert.IsCA {
		return nil, errors.New("pem is not a CA certificate")
	}
	return cert, nil
}

// ValidateWiFiSecurity checks the security of a Wi-Fi profile: wpa_psk with a passphrase secret and no EAP settings, or
// wpa_eap with EAP settings (method peap or ttls, a CA certificate, a domain suffix match) and no passphrase secret.
// psk says whether a passphrase secret is named; whether the named IDs exist is the caller's check.
func ValidateWiFiSecurity(security string, psk bool, eap *NetworkEAP) error {
	switch security {
	case WiFiSecurityPSK:
		if !psk {
			return errors.New("wpa_psk requires psk_secret_id")
		}
		if eap != nil {
			return errors.New("wpa_psk takes no eap settings")
		}
	case WiFiSecurityEAP:
		if psk {
			return errors.New("wpa_eap takes no psk_secret_id")
		}
		if eap == nil {
			return errors.New("wpa_eap requires eap settings")
		}
		if eap.Method != EAPMethodPEAP && eap.Method != EAPMethodTTLS {
			return errors.New("eap.method must be peap or ttls")
		}
		if eap.CACertificateID == "" {
			return errors.New("wpa_eap requires eap.ca_certificate_id")
		}
		if !ValidDNSName(eap.DomainSuffixMatch) {
			return errors.New("eap.domain_suffix_match must be a DNS name")
		}
		if len([]rune(eap.AnonymousIdentity)) > MaxAnonymousIdentityRunes {
			return fmt.Errorf("eap.anonymous_identity must be at most %d characters", MaxAnonymousIdentityRunes)
		}
		for _, r := range eap.AnonymousIdentity {
			if unicode.IsControl(r) {
				return errors.New("eap.anonymous_identity must not contain control characters")
			}
		}
	default:
		return errors.New("security must be wpa_psk or wpa_eap")
	}
	return nil
}

// ValidateSSID checks an SSID of 1 to 32 bytes.
func ValidateSSID(ssid string) error {
	if len(ssid) < 1 || len(ssid) > MaxSSIDBytes {
		return fmt.Errorf("ssid must be 1 to %d bytes", MaxSSIDBytes)
	}
	// The agent writes the SSID into a NetworkManager keyfile, where a control character could end the value.
	for i := 0; i < len(ssid); i++ {
		if ssid[i] < 0x20 || ssid[i] == 0x7f {
			return errors.New("ssid must not contain control characters")
		}
	}
	return nil
}

// ValidateWireGuardPeer checks the gateway and the client settings of a WireGuard profile that do not depend on the
// device: the gateway's key, its endpoint, the allowed IPs, the keepalive, the DNS servers, and that a profile routing
// every address through the tunnel does not connect by itself (plan M22 decision 27, ADR 0063 option E2).
func ValidateWireGuardPeer(p NetworkWireGuardPeer, dns []string, autoconnect bool) error {
	if !ValidWireGuardKey(p.PublicKey) {
		return errors.New("peer.public_key must be the standard base64 of 32 bytes")
	}
	if err := ValidateEndpoint(p.Endpoint); err != nil {
		return fmt.Errorf("peer.%w", err)
	}
	if err := ValidateAllowedIPs(p.AllowedIPs); err != nil {
		return fmt.Errorf("peer.%w", err)
	}
	if p.PersistentKeepalive < 0 || p.PersistentKeepalive > MaxPersistentKeepalive {
		return fmt.Errorf("peer.persistent_keepalive must be 0 to %d", MaxPersistentKeepalive)
	}
	if len(dns) > MaxWireGuardDNS {
		return fmt.Errorf("dns must list at most %d servers", MaxWireGuardDNS)
	}
	for _, d := range dns {
		// The tunnel is IPv4 only (plan M22 decision 96); an IPv4-mapped IPv6 address is refused as well.
		if a, err := netip.ParseAddr(d); err != nil || !a.Is4() {
			return fmt.Errorf("dns: %q is not an IPv4 address", d)
		}
	}
	if autoconnect && DefaultRoute(p.AllowedIPs) {
		return errors.New("autoconnect must be false when peer.allowed_ips cover every IPv4 address (such as 0.0.0.0/0)")
	}
	return nil
}

// ValidateNetwork checks a network section as the agent receives it: canonical IDs sorted per list without
// duplicates, valid names, one CA certificate per CA entry, the Wi-Fi and WireGuard rules, an EAP CA that the section
// carries, a key epoch of at least 1 and an address that is "" or an IPv4 address with its prefix length.
func ValidateNetwork(n Network) error {
	cas := map[string]bool{}
	for i, c := range n.CACertificates {
		if err := entryID("ca_certificates", i, c.ID, n.CACertificates, func(c NetworkCA) string { return c.ID }); err != nil {
			return err
		}
		if !ValidNetworkName(c.Name) {
			return fmt.Errorf("ca_certificates %s: invalid name", c.ID)
		}
		if _, err := ParseCACertificate(c.PEM); err != nil {
			return fmt.Errorf("ca_certificates %s: %w", c.ID, err)
		}
		cas[c.ID] = true
	}
	for i, w := range n.WiFi {
		if err := entryID("wifi", i, w.ID, n.WiFi, func(w NetworkWiFi) string { return w.ID }); err != nil {
			return err
		}
		if !ValidNetworkName(w.Name) {
			return fmt.Errorf("wifi %s: invalid name", w.ID)
		}
		if err := ValidateSSID(w.SSID); err != nil {
			return fmt.Errorf("wifi %s: %w", w.ID, err)
		}
		if w.PSKSecretID != "" && !canonicalUUID.MatchString(w.PSKSecretID) {
			return fmt.Errorf("wifi %s: psk_secret_id is not a canonical UUID", w.ID)
		}
		if err := ValidateWiFiSecurity(w.Security, w.PSKSecretID != "", w.EAP); err != nil {
			return fmt.Errorf("wifi %s: %w", w.ID, err)
		}
		if w.EAP != nil && !cas[w.EAP.CACertificateID] {
			return fmt.Errorf("wifi %s: eap.ca_certificate_id names no CA certificate of the section", w.ID)
		}
	}
	for i, g := range n.WireGuard {
		if err := entryID("wireguard", i, g.ID, n.WireGuard, func(g NetworkWireGuard) string { return g.ID }); err != nil {
			return err
		}
		if !ValidNetworkName(g.Name) {
			return fmt.Errorf("wireguard %s: invalid name", g.ID)
		}
		if g.KeyEpoch < 1 {
			return fmt.Errorf("wireguard %s: key_epoch must be at least 1", g.ID)
		}
		if g.Address != "" {
			if p, err := netip.ParsePrefix(g.Address); err != nil || !p.Addr().Is4() {
				return fmt.Errorf("wireguard %s: address must be an IPv4 address with its prefix length", g.ID)
			}
		}
		if s := g.Peer.PresharedKeySecretID; s != "" && !canonicalUUID.MatchString(s) {
			return fmt.Errorf("wireguard %s: peer.preshared_key_secret_id is not a canonical UUID", g.ID)
		}
		if err := ValidateWireGuardPeer(g.Peer, g.DNS, g.Autoconnect); err != nil {
			return fmt.Errorf("wireguard %s: %w", g.ID, err)
		}
	}
	return nil
}

// entryID checks that the ID of entry i of a list is a canonical UUID greater than the previous entry's.
func entryID[T any](list string, i int, id string, entries []T, idOf func(T) string) error {
	if !canonicalUUID.MatchString(id) {
		return fmt.Errorf("%s %d: id is not a canonical UUID", list, i)
	}
	if i > 0 && idOf(entries[i-1]) >= id {
		return fmt.Errorf("%s %s: not sorted by ID or listed twice", list, id)
	}
	return nil
}

// networkSecretReferences are the configuration secrets the network section names: Wi-Fi passphrases and WireGuard
// preshared keys.
func networkSecretReferences(n *Network) []string {
	if n == nil {
		return nil
	}
	var refs []string
	for _, w := range n.WiFi {
		if w.PSKSecretID != "" {
			refs = append(refs, w.PSKSecretID)
		}
	}
	for _, g := range n.WireGuard {
		if g.Peer.PresharedKeySecretID != "" {
			refs = append(refs, g.Peer.PresharedKeySecretID)
		}
	}
	return refs
}
