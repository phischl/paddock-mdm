package bao_test

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	openbao "github.com/openbao/openbao/api/v2"

	"github.com/phischl/paddock-mdm/pkg/escrow"
	"github.com/phischl/paddock-mdm/server/internal/platform/bao"
	"github.com/phischl/paddock-mdm/server/internal/testsupport/baotest"
)

// TestBundleSigning checks the M2a stop condition: OpenBao batch-signs with an Ed25519 Transit key, the compiler
// AppRole may sign and read the public key, the api AppRole may only read it.
func TestBundleSigning(t *testing.T) {
	b := baotest.Start(t)
	ctx := context.Background()
	role := b.AppRole(t, "paddock-compiler")
	compiler, err := bao.New(b.Addr, role.RoleID, role.SecretID)
	if err != nil {
		t.Fatal(err)
	}
	msgs := make([][]byte, 1003) // more than one batch
	for i := range msgs {
		msgs[i] = []byte(fmt.Sprintf("DSSEv1 4 test %d payload-%d", len(fmt.Sprint(i))+8, i))
	}
	sigs, err := compiler.SignBatch(ctx, "bundle-signing", msgs)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := compiler.PublicKeys(ctx, "bundle-signing")
	if err != nil {
		t.Fatal(err)
	}
	if len(sigs) != len(msgs) {
		t.Fatalf("%d signatures for %d messages", len(sigs), len(msgs))
	}
	for i, s := range sigs {
		pub := ed25519.PublicKey(keys[s.KeyVersion])
		if s.KeyVersion != 1 || !ed25519.Verify(pub, msgs[i], s.Value) {
			t.Fatalf("signature %d does not verify (key version %d)", i, s.KeyVersion)
		}
	}

	apiRole := b.AppRole(t, "paddock-api")
	api, err := bao.New(b.Addr, apiRole.RoleID, apiRole.SecretID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := api.PublicKeys(ctx, "bundle-signing"); err != nil {
		t.Fatalf("api cannot read the public key: %v", err)
	}
	if _, err := api.SignBatch(ctx, "bundle-signing", msgs[:1]); err == nil {
		t.Fatal("api may sign bundles")
	}
}

// TestEscrowWrap checks the M4a stop condition S1 (plan M4a decision 10): a secret encrypted on a device with Go's
// RSA-OAEP and SHA-256 to the escrow-wrap public key the compiler reads is decrypted by OpenBao Transit with the
// escrow-reader AppRole; the compiler may not decrypt and the escrow reader may not read the key.
func TestEscrowWrap(t *testing.T) {
	b := baotest.Start(t)
	ctx := context.Background()
	compilerRole := b.AppRole(t, "paddock-compiler")
	compiler, err := bao.New(b.Addr, compilerRole.RoleID, compilerRole.SecretID)
	if err != nil {
		t.Fatal(err)
	}
	version, pemKey, err := compiler.LatestPublicKeyPEM(ctx, escrow.KeyName)
	if err != nil || version != 1 {
		t.Fatalf("public key: v%d %v", version, err)
	}
	pub, err := escrow.ParsePublicKey(pemKey)
	if err != nil || pub.N.BitLen() != 4096 {
		t.Fatalf("parse public key: %v", err)
	}
	secret := []byte("Correct-Horse-Battery-Staple-24")
	ct, err := escrow.Encrypt(pub, secret)
	if err != nil {
		t.Fatal(err)
	}
	readerRole := b.AppRole(t, "paddock-escrow-reader")
	reader, err := bao.New(b.Addr, readerRole.RoleID, readerRole.SecretID)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := reader.Decrypt(ctx, escrow.KeyName, version, ct)
	if err != nil || string(plain) != string(secret) {
		t.Fatalf("decrypt: %q %v", plain, err)
	}
	if _, err := compiler.Decrypt(ctx, escrow.KeyName, version, ct); err == nil {
		t.Fatal("the compiler may decrypt escrowed secrets")
	}
	if _, _, err := reader.LatestPublicKeyPEM(ctx, escrow.KeyName); err == nil {
		t.Fatal("the escrow reader may read the key")
	}
}

// TestNotificationWrap checks ADR 0031 decision 11 and its amendment of 2026-10-31: the api AppRole encrypts webhook
// URL and secret with the derived key notification-wrap and obtains pseudonym keys only as wrapped data keys of the
// separate derived key notification-pseudonym; it never decrypts nor sees a plaintext data key. The notifier AppRole
// decrypts both and creates nothing. A ciphertext decrypts only under the organization and field it was made for; no
// other role decrypts.
func TestNotificationWrap(t *testing.T) {
	b := baotest.Start(t)
	ctx := context.Background()
	client := func(name string) *bao.Client {
		role := b.AppRole(t, name)
		c, err := bao.New(b.Addr, role.RoleID, role.SecretID)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	api, notifier, worker := client("paddock-api"), client("paddock-notifier"), client("paddock-worker")
	orgA := uuid.MustParse("7d0a3c1e-0000-4000-8000-00000000000a")
	orgB := uuid.MustParse("7d0a3c1e-0000-4000-8000-00000000000b")
	const wrap, pseud = "notification-wrap", "notification-pseudonym"
	url := []byte("https://hooks.slack.com/services/T0/B0/secret")
	ct, err := api.Encrypt(ctx, wrap, orgA, bao.FieldURL, url)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(ct, "vault:v1:") || strings.Contains(ct, string(url)) {
		t.Fatalf("ciphertext %q", ct)
	}
	plain, err := notifier.DecryptContext(ctx, wrap, orgA, bao.FieldURL, ct)
	if err != nil || string(plain) != string(url) {
		t.Fatalf("decrypt: %q %v", plain, err)
	}
	refuse := func(what string, err error) {
		t.Helper()
		if err == nil {
			t.Fatalf("%s succeeded", what)
		}
	}
	_, err = notifier.DecryptContext(ctx, wrap, orgB, bao.FieldURL, ct)
	refuse("a URL of organization A decrypting under organization B", err)
	_, err = notifier.DecryptContext(ctx, wrap, orgA, bao.FieldSecret, ct)
	refuse("a URL decrypting as the signing secret", err)
	_, err = api.DecryptContext(ctx, wrap, orgA, bao.FieldURL, ct)
	refuse("the api decrypting destination secrets", err)
	_, err = worker.DecryptContext(ctx, wrap, orgA, bao.FieldURL, ct)
	refuse("the worker decrypting destination secrets", err)
	_, err = notifier.Encrypt(ctx, wrap, orgA, bao.FieldURL, url)
	refuse("the notifier encrypting", err)

	wrapped, err := api.WrappedDataKey(ctx, pseud, orgA, bao.FieldPseudonym)
	if err != nil {
		t.Fatal(err)
	}
	key, err := notifier.DecryptContext(ctx, pseud, orgA, bao.FieldPseudonym, wrapped)
	if err != nil || len(key) != 32 {
		t.Fatalf("unwrap pseudonym key: %d bytes, %v", len(key), err)
	}
	_, err = notifier.DecryptContext(ctx, pseud, orgB, bao.FieldPseudonym, wrapped)
	refuse("a pseudonym key of organization A unwrapping under organization B", err)
	_, err = notifier.DecryptContext(ctx, pseud, orgA, bao.FieldURL, wrapped)
	refuse("a pseudonym key decrypting as a URL", err)
	_, err = api.DecryptContext(ctx, pseud, orgA, bao.FieldPseudonym, wrapped)
	refuse("the api unwrapping a pseudonym key", err)
	_, err = api.Encrypt(ctx, pseud, orgA, bao.FieldPseudonym, key)
	refuse("the api choosing a pseudonym key (encrypt on notification-pseudonym)", err)
	_, err = api.WrappedDataKey(ctx, wrap, orgA, bao.FieldPseudonym)
	refuse("the api creating data keys with notification-wrap", err)
	_, err = notifier.WrappedDataKey(ctx, pseud, orgA, bao.FieldPseudonym)
	refuse("the notifier creating data keys", err)

	apiRole := b.AppRole(t, "paddock-api")
	raw, err := openbao.NewClient(&openbao.Config{Address: b.Addr})
	if err != nil {
		t.Fatal(err)
	}
	login, err := raw.Logical().Write("auth/approle/login", map[string]any{
		"role_id": apiRole.RoleID, "secret_id": apiRole.SecretID,
	})
	if err != nil {
		t.Fatal(err)
	}
	raw.SetToken(login.Auth.ClientToken)
	_, err = raw.Logical().Write("transit/datakey/plaintext/"+pseud, map[string]any{
		"context": bao.OrganizationContext(orgA, bao.FieldPseudonym),
	})
	refuse("the api obtaining a plaintext data key", err)
}

// TestBackupWrap checks plan M15 decision 5: the api AppRole encrypts target credentials with the platform key
// backup-wrap and cannot decrypt them; only the backup AppRole decrypts.
func TestBackupWrap(t *testing.T) {
	b := baotest.Start(t)
	ctx := context.Background()
	client := func(name string) *bao.Client {
		role := b.AppRole(t, name)
		c, err := bao.New(b.Addr, role.RoleID, role.SecretID)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	api, backup, notifier := client("paddock-api"), client("paddock-backup"), client("paddock-notifier")
	const wrap = "backup-wrap"
	creds := []byte(`{"username":"svc","password":"pw"}`)
	ct, err := api.EncryptPlatform(ctx, wrap, creds)
	if err != nil {
		t.Fatal(err)
	}
	// The leak check looks for the whole plaintext, verbatim and base64-decoded: a short marker such as "svc" occurs in
	// random base64 by chance about once in 3,700 runs (PDK-976), while the JSON's quotes never occur in base64 and
	// 34 plaintext bytes never occur in the random ciphertext.
	raw, decErr := base64.StdEncoding.DecodeString(strings.TrimPrefix(ct, "vault:v1:"))
	if !strings.HasPrefix(ct, "vault:v1:") || decErr != nil || strings.Contains(ct, `"username":"svc"`) ||
		strings.Contains(string(raw), string(creds)) {
		t.Fatalf("ciphertext %q (decoding: %v)", ct, decErr)
	}
	plain, err := backup.DecryptPlatform(ctx, wrap, ct)
	if err != nil || string(plain) != string(creds) {
		t.Fatalf("decrypt: %q %v", plain, err)
	}
	if _, err := api.DecryptPlatform(ctx, wrap, ct); err == nil {
		t.Fatal("the api decrypted backup credentials")
	}
	if _, err := notifier.DecryptPlatform(ctx, wrap, ct); err == nil {
		t.Fatal("the notifier decrypted backup credentials")
	}
	if _, err := backup.EncryptPlatform(ctx, wrap, creds); err == nil {
		t.Fatal("the backup role encrypted")
	}
}

// TestOrganizationContext: the context is the lowercase canonical organization ID, ":" and the field, base64-encoded,
// whatever form the ID was parsed from.
func TestOrganizationContext(t *testing.T) {
	org := uuid.MustParse("{7D0A3C1E-ABCD-4000-8000-00000000000A}")
	for field, want := range map[bao.ContextField]string{
		bao.FieldURL:       "7d0a3c1e-abcd-4000-8000-00000000000a:url",
		bao.FieldSecret:    "7d0a3c1e-abcd-4000-8000-00000000000a:secret",
		bao.FieldPseudonym: "7d0a3c1e-abcd-4000-8000-00000000000a:pseudonym",
	} {
		raw, err := base64.StdEncoding.DecodeString(bao.OrganizationContext(org, field))
		if err != nil || string(raw) != want {
			t.Errorf("context %q (%v), want %q", raw, err, want)
		}
	}
	raw, _ := base64.StdEncoding.DecodeString(bao.OrganizationContext(uuid.Nil, bao.FieldURL))
	if string(raw) != "00000000-0000-0000-0000-000000000000:url" {
		t.Errorf("platform context %q", raw)
	}
}

// TestEscrowWrapDecryptBatch checks the batch decryption of the encrypted recovery export (plan M17 amendment b
// decision 24): more ciphertexts than MaxBatch come back in order, and only the escrow reader may decrypt them.
func TestEscrowWrapDecryptBatch(t *testing.T) {
	b := baotest.Start(t)
	ctx := context.Background()
	compilerRole := b.AppRole(t, "paddock-compiler")
	compiler, err := bao.New(b.Addr, compilerRole.RoleID, compilerRole.SecretID)
	if err != nil {
		t.Fatal(err)
	}
	version, pemKey, err := compiler.LatestPublicKeyPEM(ctx, escrow.KeyName)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := escrow.ParsePublicKey(pemKey)
	if err != nil {
		t.Fatal(err)
	}
	items := make([]bao.VersionedCiphertext, bao.MaxBatch+3)
	for i := range items {
		ct, err := escrow.Encrypt(pub, fmt.Appendf(nil, "secret-%03d", i))
		if err != nil {
			t.Fatal(err)
		}
		items[i] = bao.VersionedCiphertext{Version: version, Ciphertext: ct}
	}
	readerRole := b.AppRole(t, "paddock-escrow-reader")
	reader, err := bao.New(b.Addr, readerRole.RoleID, readerRole.SecretID)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := reader.DecryptBatch(ctx, escrow.KeyName, items)
	if err != nil || len(plain) != len(items) {
		t.Fatalf("decrypt batch: %d %v", len(plain), err)
	}
	for i, p := range plain {
		if want := fmt.Sprintf("secret-%03d", i); string(p) != want {
			t.Fatalf("item %d: %q, want %q", i, p, want)
		}
	}
	if _, err := compiler.DecryptBatch(ctx, escrow.KeyName, items[:2]); err == nil {
		t.Fatal("the compiler may decrypt escrowed secrets in a batch")
	}
}

// TestConfigSecretsKey checks plan M22 decision 19 against a real OpenBao: the api encrypts a configuration secret with
// config-secrets and cannot decrypt it, the compiler decrypts it and cannot encrypt, and the context binds the
// ciphertext to its organization and secret, so it never opens under another secret's ID or another organization.
func TestConfigSecretsKey(t *testing.T) {
	b := baotest.Start(t)
	ctx := context.Background()
	client := func(name string) *bao.Client {
		role := b.AppRole(t, name)
		c, err := bao.New(b.Addr, role.RoleID, role.SecretID)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	api, compiler, notifier := client("paddock-api"), client("paddock-compiler"), client("paddock-notifier")
	const key = "config-secrets"
	org, other := uuid.New(), uuid.New()
	id := uuid.New()
	value := []byte("wifi passphrase 7f3c9a")
	ct, err := api.Encrypt(ctx, key, org, bao.ConfigSecretField(id), value)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(ct, "vault:v1:") || strings.Contains(ct, string(value)) {
		t.Fatalf("ciphertext %q", ct)
	}
	plain, err := compiler.DecryptContext(ctx, key, org, bao.ConfigSecretField(id), ct)
	if err != nil || string(plain) != string(value) {
		t.Fatalf("compiler decrypt: %q %v", plain, err)
	}
	if _, err := api.DecryptContext(ctx, key, org, bao.ConfigSecretField(id), ct); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("the api decrypted a configuration secret: %v", err)
	}
	if _, err := notifier.DecryptContext(ctx, key, org, bao.ConfigSecretField(id), ct); err == nil {
		t.Fatal("the notifier decrypted a configuration secret")
	}
	if _, err := compiler.Encrypt(ctx, key, org, bao.ConfigSecretField(id), value); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("the compiler encrypted: %v", err)
	}
	if _, err := compiler.DecryptContext(ctx, key, org, bao.ConfigSecretField(uuid.New()), ct); !errors.Is(err, bao.ErrRefused) {
		t.Fatalf("the ciphertext under another secret's ID: %v, want ErrRefused", err)
	}
	// A 403 is not permanent: it may be a revoked token or a policy being rewritten (fix round 3).
	if _, err := api.DecryptContext(ctx, key, org, bao.ConfigSecretField(id), ct); err == nil || errors.Is(err, bao.ErrRefused) {
		t.Fatalf("the api's decrypt: %v, want a transient error", err)
	}
	// A missing Transit key: OpenBao answers 400 "encryption key not found", which is an operator's omission (transient).
	root, err := bao.NewWithToken(b.Addr, "root")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := root.DecryptContext(ctx, "no-such-key", org, bao.ConfigSecretField(id), ct); err == nil || errors.Is(err, bao.ErrRefused) {
		t.Fatalf("a missing key: %v, want a transient error", err)
	}
	unreachable, err := bao.NewWithToken("http://127.0.0.1:1", "t")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := unreachable.DecryptContext(ctx, key, org, bao.ConfigSecretField(id), ct); err == nil || errors.Is(err, bao.ErrRefused) {
		t.Fatalf("an unreachable OpenBao: %v, want a transient error", err)
	}
	if _, err := compiler.DecryptContext(ctx, key, other, bao.ConfigSecretField(id), ct); err == nil {
		t.Fatal("the ciphertext opened for another organization")
	}
}

// TestConfigSecretField: the field is "config_secret:" and the lowercase canonical secret ID.
func TestConfigSecretField(t *testing.T) {
	id := uuid.MustParse("{7D0A3C1E-ABCD-4000-8000-00000000000A}")
	if got := bao.ConfigSecretField(id); got != "config_secret:7d0a3c1e-abcd-4000-8000-00000000000a" {
		t.Fatalf("field %q", got)
	}
}

// TestDecryptContextStatus (PDK-1186 fix rounds 3 and 3b): only a 400 is ErrRefused, unless it says the Transit key
// does not exist (an operator's omission, transient); a 403 logs in again and retries once, and
// a 403 that persists, a 412, a 429, a 404 and a 5xx are transient errors. The OpenBao client itself retries 412,
// 429 and 5xx twice (api.DefaultConfig MaxRetries), hence three requests for those.
func TestDecryptContextStatus(t *testing.T) {
	plain := base64.StdEncoding.EncodeToString([]byte("v"))
	for name, tc := range map[string]struct {
		statuses   []int // answers of transit/decrypt in order; 200 answers the plaintext
		keyMissing bool  // the 400 says the Transit key does not exist
		refused    bool
		ok         bool
		logins     int
		decryption int
	}{
		"400":             {statuses: []int{400}, refused: true, logins: 1, decryption: 1},
		"400 key missing": {statuses: []int{400}, keyMissing: true, logins: 1, decryption: 1},
		"403 then 200":    {statuses: []int{403, 200}, ok: true, logins: 2, decryption: 2},
		"403 twice":       {statuses: []int{403, 403}, logins: 2, decryption: 2},
		"412":             {statuses: []int{412}, logins: 1, decryption: 3},
		"429":             {statuses: []int{429}, logins: 1, decryption: 3},
		"404":             {statuses: []int{404}, logins: 1, decryption: 1},
		"503 (sealed)":    {statuses: []int{503}, logins: 1, decryption: 3},
	} {
		t.Run(name, func(t *testing.T) {
			var mu sync.Mutex
			logins, decryptions := 0, 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/v1/auth/approle/login":
					logins++
					fmt.Fprintf(w, `{"auth":{"client_token":"t%d","lease_duration":3600}}`, logins)
				case "/v1/transit/decrypt/config-secrets":
					status := tc.statuses[min(decryptions, len(tc.statuses)-1)]
					decryptions++
					if status != http.StatusOK {
						w.WriteHeader(status)
						if tc.keyMissing {
							fmt.Fprint(w, `{"errors":["encryption key not found"]}`)
						} else {
							fmt.Fprint(w, `{"errors":["no"]}`)
						}
						return
					}
					fmt.Fprintf(w, `{"data":{"plaintext":%q}}`, plain)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer srv.Close()
			c, err := bao.New(srv.URL, "role", "id")
			if err != nil {
				t.Fatal(err)
			}
			_, err = c.DecryptContext(context.Background(), "config-secrets", uuid.New(), bao.ConfigSecretField(uuid.New()), "vault:v1:x")
			if tc.ok != (err == nil) || tc.refused != errors.Is(err, bao.ErrRefused) {
				t.Fatalf("err %v, want ok %t refused %t", err, tc.ok, tc.refused)
			}
			mu.Lock()
			defer mu.Unlock()
			if logins != tc.logins || decryptions != tc.decryption {
				t.Fatalf("%d logins and %d decryptions, want %d and %d", logins, decryptions, tc.logins, tc.decryption)
			}
		})
	}
}
