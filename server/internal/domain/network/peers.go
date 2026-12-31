package network

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/netip"
	"slices"
	"strings"
	"unicode"

	"github.com/google/uuid"
)

// Reasons of a rejected WireGuard key (plan M22 decision 50).
const (
	RejectWrongEpoch = "wrong_epoch"
	RejectRetiredKey = "retired_key"
	RejectKeyInUse   = "key_in_use"
)

// Causes of a stored WireGuard key (decision 50 rule 7): rotation when the server asked for a new key or had none,
// unrequested when the device replaced a key on its own (it lost its key, for example).
const (
	CauseRotation    = "rotation"
	CauseUnrequested = "unrequested"
)

// Statuses of a peer in the list for people (decision 52), in their precedence.
const (
	PeerRevoked         = "revoked"
	PeerLockRequested   = "lock_requested"
	PeerDeviceInactive  = "device_inactive"
	PeerOutsideAudience = "outside_audience"
	PeerAwaitingKey     = "awaiting_key"
	PeerActive          = "active"
)

// PeerStatuses are the statuses of decision 52.
var PeerStatuses = []string{PeerRevoked, PeerLockRequested, PeerDeviceInactive, PeerOutsideAudience, PeerAwaitingKey, PeerActive}

// MaxRetiredKeys is how many retired keys a peer row keeps (decision 50 rule 7).
const MaxRetiredKeys = 32

// KeyBytes decodes a WireGuard public key: the standard base64 of 32 bytes, canonical. ok is false for anything else.
func KeyBytes(s string) ([]byte, bool) {
	raw, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil || len(raw) != 32 {
		return nil, false
	}
	return raw, true
}

// KeySHA256 is the hex SHA-256 of the 32 key bytes: the row's rejected_key_sha256 (decision 50).
func KeySHA256(key []byte) string {
	sum := sha256.Sum256(key)
	return hex.EncodeToString(sum[:])
}

// KeyFingerprint is the first 8 hex characters of KeySHA256: the only key material an audit event holds (decision 50).
func KeyFingerprint(key []byte) string { return KeySHA256(key)[:8] }

// FingerprintOf is KeyFingerprint of an encoded key, or "" when it is not one.
func FingerprintOf(s string) string {
	raw, ok := KeyBytes(s)
	if !ok {
		return ""
	}
	return KeyFingerprint(raw)
}

// Peer is the state of a peer row the rules of decision 50 read.
type Peer struct {
	PublicKey          *string
	KeyEpoch           int64
	RotationRequested  bool
	RetiredPublicKeys  []string
	RejectedKeySHA256  *string
	KeyOfAnotherDevice bool // the reported key is the public key of another row of the profile
}

// Verdict is what decision 50 does with a key reported for an existing row.
type Verdict int

// Verdicts of Decide.
const (
	Keep   Verdict = iota // rule 4: the row holds the key at the epoch already
	Reject                // rules 5 and 6
	Store                 // rule 7
)

// Decision is the verdict of Decide with its reason (Reject) or cause (Store).
type Decision struct {
	Verdict Verdict
	Reason  string
	Cause   string
}

// Decide applies rules 4 to 7 of decision 50 to a key reported with an epoch for an existing row.
func Decide(row Peer, key string, epoch int64) Decision {
	switch {
	case row.PublicKey != nil && *row.PublicKey == key && row.KeyEpoch == epoch:
		return Decision{Verdict: Keep}
	case epoch != row.KeyEpoch:
		return Decision{Verdict: Reject, Reason: RejectWrongEpoch}
	case slices.Contains(row.RetiredPublicKeys, key):
		return Decision{Verdict: Reject, Reason: RejectRetiredKey}
	case row.KeyOfAnotherDevice:
		return Decision{Verdict: Reject, Reason: RejectKeyInUse}
	case row.PublicKey == nil || row.RotationRequested:
		return Decision{Verdict: Store, Cause: CauseRotation}
	default:
		return Decision{Verdict: Store, Cause: CauseUnrequested}
	}
}

// FreeAddress is the lowest host address of pool that is not the network address, the broadcast address, the
// pool's first host address (left to the gateway) or one of used (decision 50); ok is false when there is none.
func FreeAddress(pool netip.Prefix, used []netip.Addr) (netip.Addr, bool) {
	pool = pool.Masked()
	if !pool.Addr().Is4() || pool.Bits() > 30 {
		return netip.Addr{}, false
	}
	taken := make(map[netip.Addr]bool, len(used))
	for _, a := range used {
		taken[a] = true
	}
	last := broadcast(pool)
	for a := pool.Addr().Next().Next(); a.IsValid() && a.Less(last); a = a.Next() {
		if !taken[a] {
			return a, true
		}
	}
	return netip.Addr{}, false
}

func broadcast(pool netip.Prefix) netip.Addr {
	b := pool.Addr().As4()
	host := 32 - pool.Bits()
	for i := 3; i >= 0 && host > 0; i-- {
		bits := min(host, 8)
		b[i] |= byte(0xff) >> (8 - bits)
		host -= bits
	}
	return netip.AddrFrom4(b)
}

// ExportPeer is one effective peer of the list for the gateway.
type ExportPeer struct {
	DeviceID  uuid.UUID
	Hostname  string
	Address   netip.Addr
	PublicKey string
}

// ExportBody renders the list for the gateway in the exact format of plan M22 §6.4: a header line, then one block per
// peer sorted by address, blocks separated by one empty line, LF line ends. It never holds a preshared key.
func ExportBody(name string, id uuid.UUID, peers []ExportPeer) []byte {
	sorted := slices.Clone(peers)
	slices.SortFunc(sorted, func(a, b ExportPeer) int { return a.Address.Compare(b.Address) })
	var sb strings.Builder
	sb.WriteString("# Paddock WireGuard peers: " + commentText(name) + " " + id.String() + "\n")
	for i, p := range sorted {
		if i > 0 {
			sb.WriteString("\n")
		}
		sb.WriteString("[Peer]\n# " + commentText(p.Hostname) + " " + p.DeviceID.String() + "\n")
		sb.WriteString("PublicKey = " + p.PublicKey + "\n")
		sb.WriteString("AllowedIPs = " + p.Address.String() + "/32\n")
	}
	return []byte(sb.String())
}

// commentText keeps a value on its comment line: a control character could otherwise start a line the gateway's
// configuration parser reads as a key.
func commentText(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return '?'
		}
		return r
	}, s)
}

// ETag is the 64 hex characters of the SHA-256 of an export body (decision 51); the header value quotes it.
func ETag(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// ETagMatches reports whether an If-None-Match header value names the ETag (strong comparison, RFC 9110 §13.1.2; a
// list and "*" are understood).
func ETagMatches(ifNoneMatch, etag string) bool {
	for _, v := range strings.Split(ifNoneMatch, ",") {
		v = strings.TrimSpace(v)
		if v == "*" || v == `"`+etag+`"` {
			return true
		}
	}
	return false
}
