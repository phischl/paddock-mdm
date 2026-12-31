package acceptance

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/phischl/paddock-mdm/pkg/bundle"
	"github.com/phischl/paddock-mdm/test/acceptance/internal/env"
)

// gateCertificatePEM is a fresh self-signed CA certificate in PEM.
func gateCertificatePEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "Paddock Gate CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// bundleFiles returns the file specs of b by path.
func bundleFiles(t *testing.T, b *bundle.Bundle) map[string]bundle.FileSpec {
	t.Helper()
	out := map[string]bundle.FileSpec{}
	for _, r := range b.Resources {
		if r.Type != bundle.TypeFile {
			continue
		}
		var s bundle.FileSpec
		if err := json.Unmarshal(r.Spec, &s); err != nil {
			t.Fatal(err)
		}
		out[s.Path] = s
	}
	return out
}

// base64FileCount is the number of acme's managed files with base64 content.
func base64FileCount(t *testing.T, p *env.Portal) int {
	t.Helper()
	n := 0
	for page := 1; ; page++ {
		res := call(t, p, http.MethodGet, fmt.Sprintf("/api/v1/managed-files?page_size=100&page=%d", page), nil)
		expectStatus(t, res, http.StatusOK, "")
		var body struct {
			Items []struct {
				ContentEncoding string `json:"content_encoding"`
			} `json:"items"`
			Total int `json:"total"`
		}
		if err := res.JSON(&body); err != nil {
			t.Fatal(err)
		}
		for _, f := range body.Items {
			if f.ContentEncoding == "base64" {
				n++
			}
		}
		if page*100 >= body.Total {
			return n
		}
	}
}

// TestFileTriggers is the gate of PDK-1183 (plan M22 decisions 1–7, F-11-2): a file with a trigger or base64 content
// is sensitive (operator 403, administrator without step-up 403 step_up_required, API token refused); invalid triggers,
// base64 above 512 KiB and non-PEM content below the CA root are 422; the 33rd base64 file is 409 limit_reached; a
// device simulator receives content_base64 and triggers; an agent before 0.1.0-alpha.13 gets the bundle without those
// files and a compile warning agent_too_old.
func TestFileTriggers(t *testing.T) {
	acmeOperatorRoots(t)
	admin := adminUser(t, "trig")
	noStepUp := withoutStepUp(t, admin)
	operator := operatorUser(t)
	sfx := uniqueSuffix()
	g := createGroup(t, admin.Portal)
	post := func(p *env.Portal, body map[string]any) env.Response {
		return call(t, p, http.MethodPost, "/api/v1/managed-files", body)
	}
	conf := "/etc/paddock-gates/trig-" + sfx + "/app.conf"
	withTrigger := map[string]any{"path": conf, "content": "a=1\n", "device_group_id": g.id, "triggers": []string{"dconf_update"}}

	t.Run("tier", func(t *testing.T) {
		expectRefusal(t, admin.Portal, post(operator.Portal, withTrigger), http.StatusForbidden, "forbidden", "managed_file.created")
		expectRefusal(t, admin.Portal, post(noStepUp, withTrigger), http.StatusForbidden, "step_up_required", "managed_file.created")
		alice := login(t, env.Alice)
		token := tokenPortal(t, createAPIToken(t, alice, env.Alice, "org_admin").Secret)
		expectRefusal(t, alice, post(token, withTrigger), http.StatusForbidden, "step_up_required", "managed_file.created")
		blob := map[string]any{"path": "/etc/paddock-gates/trig-" + sfx + "/blob.bin", "content": "AAEC", "content_encoding": "base64", "device_group_id": g.id}
		expectRefusal(t, admin.Portal, post(operator.Portal, blob), http.StatusForbidden, "forbidden", "managed_file.created")
	})

	t.Run("validation", func(t *testing.T) {
		admin.stepUp(t)
		over := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xaa}, 512<<10+1))
		for name, body := range map[string]map[string]any{
			"512 KiB + 1":     {"path": "/opt/paddock-gates/trig-" + sfx + "/big.bin", "content": over, "content_encoding": "base64"},
			"unknown trigger": {"path": "/opt/paddock-gates/trig-" + sfx + "/t.conf", "content": "x", "triggers": []string{"reboot"}},
			"protected unit":  {"path": "/opt/paddock-gates/trig-" + sfx + "/t.conf", "content": "x", "triggers": []string{"restart_unit:paddock-supervisor.service"}},
			"non-PEM CA":      {"path": "/usr/local/share/ca-certificates/paddock/trig-" + sfx + ".crt", "content": "not a certificate\n"},
		} {
			res := post(admin.Portal, body)
			if res.Status != http.StatusUnprocessableEntity {
				t.Errorf("%s: HTTP %d %s", name, res.Status, res.Body)
				continue
			}
			expectStatus(t, res, http.StatusUnprocessableEntity, "invalid_request")
			expectOneEvent(t, admin.Portal, res.RequestID, "managed_file.created", "failure")
		}
	})

	var caPath string
	t.Run("create and deliver", func(t *testing.T) {
		admin.stepUp(t)
		res := post(admin.Portal, withTrigger)
		expectStatus(t, res, http.StatusCreated, "")
		createdIDFor(t, t, admin.Portal, "/api/v1/managed-files", res)
		var created struct {
			Tier            string   `json:"tier"`
			Triggers        []string `json:"triggers"`
			ContentEncoding string   `json:"content_encoding"`
		}
		if err := res.JSON(&created); err != nil || created.Tier != "sensitive" || !slices.Equal(created.Triggers, []string{"dconf_update"}) ||
			created.ContentEncoding != "text" {
			t.Fatalf("created %s (%v)", res.Body, err)
		}
		if ev := expectOneEvent(t, admin.Portal, res.RequestID, "managed_file.created", "success"); ev.Params["tier"] != "sensitive" || !ev.Actor.StepUp {
			t.Fatalf("event %+v", ev)
		}
		caPath = "/usr/local/share/ca-certificates/paddock/trig-" + sfx + ".crt"
		res = post(admin.Portal, map[string]any{"path": caPath, "content": gateCertificatePEM(t), "device_group_id": g.id,
			"triggers": []string{"update_ca_certificates"}})
		expectStatus(t, res, http.StatusCreated, "")
		createdIDFor(t, t, admin.Portal, "/api/v1/managed-files", res)
		blob := "/opt/paddock-gates/trig-" + sfx + "/blob.bin"
		res = post(admin.Portal, map[string]any{"path": blob, "content": "AAEC", "content_encoding": "base64", "device_group_id": g.id})
		expectStatus(t, res, http.StatusCreated, "")
		createdIDFor(t, t, admin.Portal, "/api/v1/managed-files", res)

		current := activeDevice(t, admin.Portal, g.id, "trig-current-"+sfx)
		b := latestBundle(t, current, 2*time.Minute, func(b *bundle.Bundle) bool { return len(bundleFiles(t, b)) >= 3 })
		files := bundleFiles(t, b)
		if s := files[caPath]; !slices.Equal(s.Triggers, []string{"update_ca_certificates"}) {
			t.Errorf("CA file %+v", s)
		}
		if s := files[conf]; !slices.Equal(s.Triggers, []string{"dconf_update"}) {
			t.Errorf("trigger file %+v", s)
		}
		if s := files[blob]; s.ContentBase64 != "AAEC" || s.Content != "" {
			t.Errorf("base64 file %+v", s)
		}

		old := activeDevice(t, admin.Portal, g.id, "trig-old-"+sfx)
		old.AgentVersion = "0.1.0-alpha.12"
		b = latestBundle(t, old, 2*time.Minute, func(b *bundle.Bundle) bool { return b != nil })
		for path := range bundleFiles(t, b) {
			if path == conf || path == caPath || path == blob {
				t.Errorf("an alpha.12 agent got %s", path)
			}
		}
		type warning struct {
			Code   string         `json:"code"`
			Params map[string]any `json:"params"`
		}
		query := url.Values{"device_id": {old.DeviceID}, "code": {"agent_too_old"}, "page_size": {"100"}}.Encode()
		var got []warning
		for deadline := time.Now().Add(time.Minute); ; time.Sleep(time.Second) {
			res := call(t, admin.Portal, http.MethodGet, "/api/v1/compile-warnings?"+query, nil)
			expectStatus(t, res, http.StatusOK, "")
			var page struct {
				Items []warning `json:"items"`
			}
			if err := res.JSON(&page); err != nil {
				t.Fatal(err)
			}
			got = page.Items
			if len(got) == 3 || time.Now().After(deadline) {
				break
			}
		}
		var resources []string
		for _, w := range got {
			if w.Params["required_version"] != "0.1.0-alpha.13" {
				t.Errorf("warning %+v", w)
			}
			resources = append(resources, fmt.Sprint(w.Params["resource"]))
		}
		slices.Sort(resources)
		want := []string{"file:" + blob, "file:" + conf, "file:" + caPath}
		slices.Sort(want)
		if !slices.Equal(resources, want) {
			t.Fatalf("agent_too_old warnings for %v, want %v", resources, want)
		}
	})

	t.Run("base64 limit", func(t *testing.T) {
		admin.stepUp(t)
		for i := base64FileCount(t, admin.Portal); i < 32; i++ {
			res := post(admin.Portal, map[string]any{"path": fmt.Sprintf("/opt/paddock-gates/trig-%s/limit-%d.bin", sfx, i),
				"content": "AA==", "content_encoding": "base64", "device_group_id": g.id})
			expectStatus(t, res, http.StatusCreated, "")
			createdIDFor(t, t, admin.Portal, "/api/v1/managed-files", res)
		}
		res := post(admin.Portal, map[string]any{"path": "/opt/paddock-gates/trig-" + sfx + "/limit-33.bin", "content": "AA==",
			"content_encoding": "base64", "device_group_id": g.id})
		expectStatus(t, res, http.StatusConflict, "limit_reached")
		expectOneEvent(t, admin.Portal, res.RequestID, "managed_file.created", "failure")
	})
}
