package device_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/phischl/paddock-mdm/pkg/protocol"
	"github.com/phischl/paddock-mdm/server/internal/ingest"
)

// TestCheckinSecretsPublicKey (plan M22 decision 16): the base64 of 32 bytes reaches the heartbeat; any other value is
// dropped, the check-in still succeeds, and the log names the length only, never the value.
func TestCheckinSecretsPublicKey(t *testing.T) {
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	e := newEnv(t, 0, 0)
	c := newClient(t)
	id := e.enrolled(c, "active")
	seq := int64(0)
	checkin := func(key string, valid bool) ingest.Heartbeat {
		t.Helper()
		body := checkinBody(0)
		body.SecretsPublicKey = key
		r := e.send(c, request{method: "POST", path: "/v1/checkin", device: id.String(), body: body, seq: seq, skipReqCheck: !valid})
		if r.status != http.StatusOK {
			t.Fatalf("checkin: %d %s", r.status, r.body)
		}
		var out protocol.CheckinResponse
		_ = json.Unmarshal(r.body, &out)
		seq = out.Seq
		var hb ingest.Heartbeat
		_ = json.Unmarshal(e.pub.last(t).Body, &hb)
		return hb
	}
	key := bytes.Repeat([]byte{0xa5}, 32)
	if got := checkin(base64.StdEncoding.EncodeToString(key), true).SecretsPublicKey; !bytes.Equal(got, key) {
		t.Fatalf("valid key: %x", got)
	}
	if got := checkin("", true).SecretsPublicKey; got != nil {
		t.Fatalf("absent key: %x", got)
	}
	buf.Reset()
	invalid := map[string]string{
		"31 bytes":   base64.StdEncoding.EncodeToString(key[:31]),
		"33 bytes":   base64.StdEncoding.EncodeToString(append(bytes.Clone(key), 0x5a)),
		"url base64": base64.URLEncoding.EncodeToString(bytes.Repeat([]byte{0xfb}, 32)),
		"raw base64": base64.RawStdEncoding.EncodeToString(key),
		"not base64": "planted-not-a-key-value!!",
	}
	for name, v := range invalid {
		if got := checkin(v, false).SecretsPublicKey; got != nil {
			t.Errorf("%s: %x passed on", name, got)
		}
	}
	logs := buf.String()
	if n := strings.Count(logs, "ignoring a malformed device encryption key"); n != len(invalid) {
		t.Fatalf("%d log lines for %d malformed keys:\n%s", n, len(invalid), logs)
	}
	for name, v := range invalid {
		if strings.Contains(logs, v) {
			t.Fatalf("%s: the value is in the gateway's logs:\n%s", name, logs)
		}
	}
}
