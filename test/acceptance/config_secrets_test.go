package acceptance

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/phischl/paddock-mdm/test/acceptance/internal/env"
	"github.com/phischl/paddock-mdm/test/acceptance/internal/stack"
)

// TestConfigSecrets is the gate of PDK-1186 (plan M22 decisions 19, 20 and 24): a configuration secret is write-only,
// stored as Transit ciphertext, versioned on replacement and audited with name and version only; only an
// administrator with a step-up writes one, an API token never; the api's OpenBao credential cannot decrypt it and the
// compiler's cannot encrypt; no log line, audit event or response carries the value.
func TestConfigSecrets(t *testing.T) {
	start := time.Now().Add(-time.Second)
	admin := adminUser(t, "cs-admin")
	const collection = "/api/v1/config-secrets"
	marker := "cs-marker-" + uniqueSuffix()
	rotatedMarker := marker + "-rotated"
	leaks := []string{marker, base64.StdEncoding.EncodeToString([]byte(marker)), base64.StdEncoding.EncodeToString([]byte(rotatedMarker))}
	noLeak := func(t *testing.T, what string, body []byte) {
		t.Helper()
		for _, l := range leaks {
			if bytes.Contains(body, []byte(l)) {
				t.Fatalf("%s carries the value: %s", what, body)
			}
		}
	}
	name := "cs-" + strings.ToLower(uniqueSuffix())
	body := func(value string) map[string]any {
		return map[string]any{"name": name, "value": base64.StdEncoding.EncodeToString([]byte(value))}
	}

	admin.stepUp(t)
	res := call(t, admin.Portal, http.MethodPost, collection, body(marker))
	expectStatus(t, res, http.StatusCreated, "")
	noLeak(t, "the create response", res.Body)
	var created struct {
		ID      string `json:"id"`
		Name    string `json:"name"`
		Version int64  `json:"version"`
	}
	if err := res.JSON(&created); err != nil || created.Name != name || created.Version != 1 || bytes.Contains(res.Body, []byte(`"value"`)) {
		t.Fatalf("created %s (%v)", res.Body, err)
	}
	if loc := res.Header.Get("Location"); loc != collection+"/"+created.ID {
		t.Fatalf("Location %q", loc)
	}
	ev := expectOneEvent(t, admin.Portal, res.RequestID, "config_secret.created", "success")
	if !ev.Actor.StepUp || len(ev.Params) != 2 || ev.Params["name"] != name || ev.Params["version"] != float64(1) {
		t.Fatalf("event params %v step-up %t", ev.Params, ev.Actor.StepUp)
	}
	for _, get := range []string{collection + "/" + created.ID, collection + "?page_size=100&q=" + name} {
		got := call(t, admin.Portal, http.MethodGet, get, nil)
		expectStatus(t, got, http.StatusOK, "")
		noLeak(t, "GET "+get, got.Body)
		if bytes.Contains(got.Body, []byte(`"value"`)) || !bytes.Contains(got.Body, []byte(created.ID)) {
			t.Fatalf("GET %s: %s", get, got.Body)
		}
	}
	ciphertext := storedCiphertext(t, created.ID)
	if !strings.HasPrefix(ciphertext, "vault:v1:") {
		t.Fatalf("stored column is not Transit ciphertext: %.12q", ciphertext)
	}
	noLeak(t, "the stored column", []byte(ciphertext))

	admin.stepUp(t)
	res = call(t, admin.Portal, http.MethodPut, collection+"/"+created.ID, map[string]any{"value": base64.StdEncoding.EncodeToString([]byte(rotatedMarker))})
	expectStatus(t, res, http.StatusOK, "")
	noLeak(t, "the replace response", res.Body)
	if ev := expectOneEvent(t, admin.Portal, res.RequestID, "config_secret.rotated", "success"); ev.Params["version"] != float64(2) {
		t.Fatalf("rotated params %v", ev.Params)
	}
	if next := storedCiphertext(t, created.ID); next == ciphertext {
		t.Fatal("the replacement kept the ciphertext")
	}

	t.Run("refused writers", func(t *testing.T) {
		res := call(t, withoutStepUp(t, admin), http.MethodPost, collection, body("x"))
		expectStatus(t, res, http.StatusForbidden, "step_up_required")
		expectOneEvent(t, admin.Portal, res.RequestID, "config_secret.created", "denied")
		op := operatorUser(t)
		expectStatus(t, call(t, op.Portal, http.MethodPost, collection, body("x")), http.StatusForbidden, "forbidden")
		expectStatus(t, call(t, op.Portal, http.MethodGet, collection, nil), http.StatusForbidden, "forbidden")
		alice := login(t, env.Alice)
		token := tokenPortal(t, createAPIToken(t, alice, env.Alice, "org_admin").Secret)
		for _, req := range []struct{ method, path string }{
			{http.MethodPost, collection}, {http.MethodPut, collection + "/" + created.ID}, {http.MethodDelete, collection + "/" + created.ID},
		} {
			res := call(t, token, req.method, req.path, body("x"))
			expectStatus(t, res, http.StatusForbidden, "step_up_required")
		}
	})

	t.Run("OpenBao policy split", func(t *testing.T) {
		org := orgOf(t, admin.Portal)
		ctxField := base64.StdEncoding.EncodeToString([]byte(org.String() + ":config_secret:" + created.ID))
		api, compiler := appRoleToken(t, "paddock-api"), appRoleToken(t, "paddock-compiler")
		plain := base64.StdEncoding.EncodeToString([]byte("policy-probe"))
		if status, _ := transit(t, compiler, "encrypt", map[string]any{"plaintext": plain, "context": ctxField}); status != http.StatusForbidden {
			t.Fatalf("the compiler's token encrypted: %d", status)
		}
		status, out := transit(t, api, "encrypt", map[string]any{"plaintext": plain, "context": ctxField})
		ct, _ := out["ciphertext"].(string)
		if status != http.StatusOK || ct == "" {
			t.Fatalf("the api's token could not encrypt: %d", status)
		}
		if status, _ := transit(t, api, "decrypt", map[string]any{"ciphertext": ct, "context": ctxField}); status != http.StatusForbidden {
			t.Fatalf("the api's token decrypted: %d", status)
		}
		if status, out := transit(t, compiler, "decrypt", map[string]any{"ciphertext": ct, "context": ctxField}); status != http.StatusOK || out["plaintext"] != plain {
			t.Fatalf("the compiler's token could not decrypt: %d", status)
		}
	})

	admin.stepUp(t)
	res = call(t, admin.Portal, http.MethodDelete, collection+"/"+created.ID, nil)
	expectStatus(t, res, http.StatusNoContent, "")
	expectOneEvent(t, admin.Portal, res.RequestID, "config_secret.deleted", "success")
	expectStatus(t, call(t, admin.Portal, http.MethodGet, collection+"/"+created.ID, nil), http.StatusNotFound, "not_found")

	t.Run("no value in logs", func(t *testing.T) {
		for _, service := range []string{"paddock-api", "paddock-compiler", "paddock-worker", "paddock-outbox-relay"} {
			out, err := stack.Compose(testContext(t, time.Minute), nil, "logs", "--no-color", "--no-log-prefix",
				"--since", start.UTC().Format(time.RFC3339), service)
			if err != nil {
				t.Fatalf("logs of %s: %v", service, err)
			}
			for _, l := range leaks {
				if strings.Contains(out, l) {
					t.Fatalf("the log of %s carries the value", service)
				}
			}
		}
	})
}

// storedCiphertext reads the stored column of a configuration secret as the database owner.
func storedCiphertext(t *testing.T, id string) string {
	t.Helper()
	dsn, err := stack.PaddockOwnerDSN()
	if err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.Connect(testContext(t, time.Minute), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.Background()) }()
	var ct string
	if err := conn.QueryRow(testContext(t, time.Minute), "SELECT ciphertext FROM config_secret WHERE id = $1", uuid.MustParse(id)).Scan(&ct); err != nil {
		t.Fatal(err)
	}
	return ct
}

// openBaoURL is the development stack's OpenBao on the loopback interface.
func openBaoURL() string { return stack.LoopbackURL("PADDOCK_DEV_OPENBAO_PORT", "8200") }

// appRoleToken logs in with the AppRole credentials openbao-configure.sh wrote for role and returns the client token.
func appRoleToken(t *testing.T, role string) string {
	t.Helper()
	status, out := baoRequest(t, "", "auth/approle/login", map[string]any{
		"role_id": mustSecret(t, "approle/"+role+"/role_id"), "secret_id": mustSecret(t, "approle/"+role+"/secret_id"),
	})
	auth, _ := out["auth"].(map[string]any)
	tok, _ := auth["client_token"].(string)
	if status != http.StatusOK || tok == "" {
		t.Fatalf("AppRole login of %s: %d", role, status)
	}
	return tok
}

// transit calls transit/<op>/config-secrets with a client token and returns the status and the response's data.
func transit(t *testing.T, tok, op string, body map[string]any) (int, map[string]any) {
	t.Helper()
	status, out := baoRequest(t, tok, "transit/"+op+"/config-secrets", body)
	data, _ := out["data"].(map[string]any)
	return status, data
}

func baoRequest(t *testing.T, tok, path string, body map[string]any) (int, map[string]any) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(testContext(t, time.Minute), http.MethodPost, openBaoURL()+"/v1/"+path, bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if tok != "" {
		req.Header.Set("X-Vault-Token", tok)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("OpenBao %s: %v", path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil && resp.StatusCode != http.StatusNoContent {
		t.Fatalf("OpenBao %s: %d: %v", path, resp.StatusCode, err)
	}
	if !slices.Contains([]int{http.StatusOK, http.StatusForbidden}, resp.StatusCode) {
		t.Fatalf("OpenBao %s: %s", path, fmt.Sprint(resp.StatusCode))
	}
	return resp.StatusCode, out
}
