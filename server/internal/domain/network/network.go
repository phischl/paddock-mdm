// Package network holds the rules of the network profiles an organization defines (plan M22 decisions 25 to 29, ADR
// 0063 decision 5, ADR 0066): what a CA certificate, a Wi-Fi and a WireGuard profile must satisfy, which of them apply
// to a device, and when a WireGuard address pool is exhausted. The rules a device checks too are in pkg/bundle.
package network

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/pkg/bundle"
	"github.com/phischl/paddock-mdm/server/internal/domain/managedconfig"
)

// Kinds of network profiles, as audit params and compile warnings name them.
const (
	KindCACertificate = "ca_certificate"
	KindWiFi          = "wifi"
	KindWireGuard     = "wireguard"
)

// Bounds of a WireGuard address pool (decision 27).
const (
	MinPoolPrefix = 16
	MaxPoolPrefix = 28
)

var errName = errors.New("name: lower-case letters, digits and hyphens, 1 to 63 characters, starting with a letter or digit")

// CA is a validated CA certificate: its SHA-256 fingerprint (lower-case hex of the DER) and its expiry.
type CA struct {
	Fingerprint string
	NotAfter    time.Time
}

// ValidateCA checks a CA certificate's name and that pem is exactly one CA certificate (decision 27).
func ValidateCA(name, pem string) (CA, error) {
	if !bundle.ValidNetworkName(name) {
		return CA{}, errName
	}
	cert, err := bundle.ParseCACertificate(pem)
	if err != nil {
		return CA{}, err
	}
	sum := sha256.Sum256(cert.Raw)
	return CA{Fingerprint: hex.EncodeToString(sum[:]), NotAfter: cert.NotAfter.UTC()}, nil
}

// WiFi are the fields of a Wi-Fi profile. EAP is stored as JSON in its bundle form.
type WiFi struct {
	Name        string
	SSID        string
	Security    string
	PSKSecretID *uuid.UUID
	EAP         *bundle.NetworkEAP
}

// ValidateWiFi checks a Wi-Fi profile (decision 27): name, an SSID of 1 to 32 bytes, wpa_psk with a passphrase secret
// or wpa_eap with method peap or ttls, a CA certificate and a domain suffix match. An EAP profile never stores an
// identity or a password: the request contract has no field for them.
func ValidateWiFi(w WiFi) error {
	if !bundle.ValidNetworkName(w.Name) {
		return errName
	}
	if err := bundle.ValidateSSID(w.SSID); err != nil {
		return err
	}
	if err := bundle.ValidateWiFiSecurity(w.Security, w.PSKSecretID != nil, w.EAP); err != nil {
		return err
	}
	if w.EAP != nil {
		if _, err := uuid.Parse(w.EAP.CACertificateID); err != nil {
			return errors.New("eap.ca_certificate_id must be a UUID")
		}
	}
	return nil
}

// WireGuard are the fields of a WireGuard profile.
type WireGuard struct {
	Name        string
	AddressPool string
	DNS         []string
	Autoconnect bool
	Peer        bundle.NetworkWireGuardPeer
}

// ValidateWireGuard checks a WireGuard profile (decision 27) and returns its address pool: an IPv4 CIDR in network
// form between /16 and /28, the gateway's key, endpoint and allowed IPs, and autoconnect false for a profile that
// routes every address through the tunnel.
func ValidateWireGuard(w WireGuard) (netip.Prefix, error) {
	if !bundle.ValidNetworkName(w.Name) {
		return netip.Prefix{}, errName
	}
	pool, err := netip.ParsePrefix(w.AddressPool)
	if err != nil || !pool.Addr().Is4() || pool != pool.Masked() {
		return netip.Prefix{}, errors.New("address_pool must be an IPv4 CIDR in network form")
	}
	if pool.Bits() < MinPoolPrefix || pool.Bits() > MaxPoolPrefix {
		return netip.Prefix{}, fmt.Errorf("address_pool must be between /%d and /%d", MinPoolPrefix, MaxPoolPrefix)
	}
	if err := bundle.ValidateWireGuardPeer(w.Peer, w.DNS, w.Autoconnect); err != nil {
		return netip.Prefix{}, err
	}
	return pool, nil
}

// PoolCapacity is the number of tunnel addresses a pool of the prefix length hands out: every host address except the
// network address, the broadcast address and the first host address, which is the gateway's (decision 50).
func PoolCapacity(prefixLength int) int64 {
	if prefixLength < 0 || prefixLength > 30 {
		return 0
	}
	return int64(1)<<(32-prefixLength) - 3
}

// PoolExhausted reports whether a pool of the prefix length with peers rows has no free address left.
func PoolExhausted(prefixLength int, peers int64) bool { return peers >= PoolCapacity(prefixLength) }

// Scoped is a CA certificate or Wi-Fi profile with its device group (nil for the organization).
type Scoped[T any] struct {
	ID      uuid.UUID
	GroupID *uuid.UUID
	Name    string
	Value   T
}

// Resolve selects the CA certificates or Wi-Fi profiles that apply to a device in groups, by name, with the rules of
// managed files (decision 25): a device group's definition over the organization's, the smallest ID among several
// groups' definitions, the others reported as conflicts. The result is sorted by ID.
func Resolve[T any](defs []Scoped[T], groups []uuid.UUID) ([]Scoped[T], []managedconfig.Conflict) {
	out, conflicts := managedconfig.ResolveBy(defs, groups, func(d Scoped[T]) (string, uuid.UUID, *uuid.UUID) {
		return d.Name, d.ID, d.GroupID
	})
	slices.SortFunc(out, func(a, b Scoped[T]) int { return strings.Compare(a.ID.String(), b.ID.String()) })
	return out, conflicts
}
