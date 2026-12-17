package network_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/server/internal/domain/network"
)

func wgKey(b byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32)) }

// TestExportBodyGolden is plan M22 §6.4 and decision 51: the body equals the golden file byte for byte (sorted by
// address whatever the input order, blocks separated by one empty line, LF line ends), the ETag is the SHA-256 of
// the body, and no preshared key is in it.
func TestExportBodyGolden(t *testing.T) {
	want, err := os.ReadFile("testdata/peers_export.golden")
	if err != nil {
		t.Fatal(err)
	}
	peers := []network.ExportPeer{
		{DeviceID: uuid.MustParse("0193a1b2-0000-7000-8000-0000000000a3"), Hostname: "laptop-03",
			Address: netip.MustParseAddr("10.20.0.3"), PublicKey: wgKey(3)},
		{DeviceID: uuid.MustParse("0193a1b2-0000-7000-8000-0000000000a2"), Hostname: "laptop-02",
			Address: netip.MustParseAddr("10.20.0.2"), PublicKey: wgKey(2)},
	}
	body := network.ExportBody("office-vpn", uuid.MustParse("0193a1b2-0000-7000-8000-000000000001"), peers)
	if !bytes.Equal(body, want) {
		t.Fatalf("body\n%s\nwant\n%s", body, want)
	}
	sum := sha256.Sum256(body)
	if got := network.ETag(body); got != hex.EncodeToString(sum[:]) || len(got) != 64 {
		t.Fatalf("etag %s", got)
	}
	if strings.Contains(strings.ToLower(string(body)), "presharedkey") || bytes.Contains(body, []byte("\r")) {
		t.Fatal("the body holds a preshared key or a CR")
	}
	empty := network.ExportBody("office-vpn", uuid.MustParse("0193a1b2-0000-7000-8000-000000000001"), nil)
	if string(empty) != "# Paddock WireGuard peers: office-vpn 0193a1b2-0000-7000-8000-000000000001\n" {
		t.Fatalf("empty list %q", empty)
	}
	hostile := network.ExportBody("vpn", uuid.Nil, []network.ExportPeer{{Hostname: "a\nPublicKey = x", Address: netip.MustParseAddr("10.0.0.2"),
		PublicKey: wgKey(1)}})
	if strings.Count(string(hostile), "PublicKey") != 2 || strings.Contains(string(hostile), "\nPublicKey = x") {
		t.Fatalf("a control character in a hostname started a line: %q", hostile)
	}
}

func TestETagMatches(t *testing.T) {
	etag := strings.Repeat("ab", 32)
	for _, c := range []struct {
		header string
		want   bool
	}{
		{`"` + etag + `"`, true}, {`"x", "` + etag + `"`, true}, {"*", true},
		{etag, false}, {`W/"` + etag + `"`, false}, {`"other"`, false}, {"", false},
	} {
		if got := network.ETagMatches(c.header, etag); got != c.want {
			t.Errorf("%q: %v, want %v", c.header, got, c.want)
		}
	}
}

// TestFreeAddress is decision 50 rule 3: the lowest host address that is not the network address, the gateway's first
// host address, the broadcast address or a used one.
func TestFreeAddress(t *testing.T) {
	pool := netip.MustParsePrefix("10.9.0.0/29")
	a := netip.MustParseAddr
	if got, ok := network.FreeAddress(pool, nil); !ok || got != a("10.9.0.2") {
		t.Fatalf("first %v %v", got, ok)
	}
	if got, ok := network.FreeAddress(pool, []netip.Addr{a("10.9.0.2")}); !ok || got != a("10.9.0.3") {
		t.Fatalf("second %v %v", got, ok)
	}
	if got, ok := network.FreeAddress(pool, []netip.Addr{a("10.9.0.2"), a("10.9.0.4")}); !ok || got != a("10.9.0.3") {
		t.Fatalf("gap %v %v", got, ok)
	}
	full := []netip.Addr{a("10.9.0.2"), a("10.9.0.3"), a("10.9.0.4"), a("10.9.0.5"), a("10.9.0.6")}
	if got, ok := network.FreeAddress(pool, full); ok {
		t.Fatalf("a full /29 handed out %v (the broadcast address is .7)", got)
	}
	if int64(len(full)) != network.PoolCapacity(29) {
		t.Fatalf("capacity %d, addresses %d", network.PoolCapacity(29), len(full))
	}
	if got, ok := network.FreeAddress(netip.MustParsePrefix("10.8.0.0/16"), nil); !ok || got != a("10.8.0.2") {
		t.Fatalf("/16 %v %v", got, ok)
	}
}

// TestDecide is rules 4 to 7 of decision 50 in their order.
func TestDecide(t *testing.T) {
	k1, k2, k3 := wgKey(1), wgKey(2), wgKey(3)
	for _, c := range []struct {
		name  string
		row   network.Peer
		key   string
		epoch int64
		want  network.Decision
	}{
		{"same key, same epoch", network.Peer{PublicKey: &k1, KeyEpoch: 1}, k1, 1, network.Decision{Verdict: network.Keep}},
		{"wrong epoch", network.Peer{PublicKey: &k1, KeyEpoch: 2}, k1, 1, network.Decision{Verdict: network.Reject, Reason: network.RejectWrongEpoch}},
		{"wrong epoch wins over retired", network.Peer{KeyEpoch: 2, RetiredPublicKeys: []string{k2}}, k2, 1,
			network.Decision{Verdict: network.Reject, Reason: network.RejectWrongEpoch}},
		{"retired", network.Peer{KeyEpoch: 2, RetiredPublicKeys: []string{k2}}, k2, 2, network.Decision{Verdict: network.Reject, Reason: network.RejectRetiredKey}},
		{"in use", network.Peer{KeyEpoch: 1, KeyOfAnotherDevice: true}, k3, 1, network.Decision{Verdict: network.Reject, Reason: network.RejectKeyInUse}},
		{"awaited", network.Peer{KeyEpoch: 2}, k2, 2, network.Decision{Verdict: network.Store, Cause: network.CauseRotation}},
		{"requested", network.Peer{PublicKey: &k1, KeyEpoch: 2, RotationRequested: true}, k2, 2, network.Decision{Verdict: network.Store, Cause: network.CauseRotation}},
		{"lost key", network.Peer{PublicKey: &k1, KeyEpoch: 1}, k2, 1, network.Decision{Verdict: network.Store, Cause: network.CauseUnrequested}},
	} {
		if got := network.Decide(c.row, c.key, c.epoch); got != c.want {
			t.Errorf("%s: %+v, want %+v", c.name, got, c.want)
		}
	}
}

func TestKeyBytesAndFingerprint(t *testing.T) {
	raw, ok := network.KeyBytes(wgKey(7))
	if !ok || len(raw) != 32 {
		t.Fatal("a valid key was refused")
	}
	for _, bad := range []string{"", "abc", base64.StdEncoding.EncodeToString(make([]byte, 31)), base64.RawStdEncoding.EncodeToString(make([]byte, 32)),
		base64.URLEncoding.EncodeToString(bytes.Repeat([]byte{0xfb}, 32))} {
		if _, ok := network.KeyBytes(bad); ok {
			t.Errorf("%q accepted", bad)
		}
	}
	sum := sha256.Sum256(raw)
	if fp := network.KeyFingerprint(raw); fp != hex.EncodeToString(sum[:4]) || len(fp) != 8 || network.FingerprintOf(wgKey(7)) != fp {
		t.Fatalf("fingerprint %s", fp)
	}
}
