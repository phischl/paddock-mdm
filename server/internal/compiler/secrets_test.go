package compiler_test

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/pkg/bundle"
	"github.com/phischl/paddock-mdm/pkg/secretbox"
	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/compiler"
	"github.com/phischl/paddock-mdm/server/internal/domain/statechange"
	"github.com/phischl/paddock-mdm/server/internal/platform/bao"
)

// fakeTransit plays Transit for config-secrets: each ciphertext the test stored decrypts to its value only under the
// key, organization and field it was made for, and it counts the decryptions.
type fakeTransit struct {
	mu     sync.Mutex
	values map[string]transitEntry
	calls  int
}

type transitEntry struct {
	org   uuid.UUID
	field bao.ContextField
	value string
}

func (f *fakeTransit) DecryptContext(_ context.Context, key string, org uuid.UUID, field bao.ContextField, ciphertext string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	e, ok := f.values[ciphertext]
	if !ok || key != app.ConfigSecretsKey || e.org != org || e.field != field {
		return nil, errors.New("bound to another context")
	}
	return []byte(e.value), nil
}

func (f *fakeTransit) decrypts() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

// secretsWorld is a world whose compiler seals through fakeTransit and whose bundles name the secrets of uses.
type secretsWorld struct {
	*world
	transit *fakeTransit
	mu      sync.Mutex
	uses    map[uuid.UUID]map[string][]uuid.UUID
	dropped map[uuid.UUID][]string
}

func newSecretsWorld(t *testing.T) *secretsWorld {
	t.Helper()
	tr := &fakeTransit{values: map[string]transitEntry{}}
	w := &secretsWorld{world: newWorldConfig(t, func(c *compiler.Config) { c.Secrets = tr }), transit: tr,
		uses: map[uuid.UUID]map[string][]uuid.UUID{}, dropped: map[uuid.UUID][]string{}}
	w.comp.SetSecretUses(func(device uuid.UUID) map[string][]uuid.UUID {
		w.mu.Lock()
		defer w.mu.Unlock()
		return w.uses[device]
	}, func(device uuid.UUID, resource string) {
		w.mu.Lock()
		defer w.mu.Unlock()
		w.dropped[device] = append(w.dropped[device], resource)
	})
	return w
}

// store writes a secret at version with value as Transit ciphertext.
func (w *secretsWorld) store(id uuid.UUID, version int64, value string) {
	w.t.Helper()
	ct := "vault:v1:" + uuid.NewString()
	w.transit.mu.Lock()
	w.transit.values[ct] = transitEntry{org: w.org, field: bao.ConfigSecretField(id), value: value}
	w.transit.mu.Unlock()
	w.exec(`INSERT INTO config_secret (id, organization_id, name, version, ciphertext) VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (id) DO UPDATE SET version = excluded.version, ciphertext = excluded.ciphertext`,
		id, w.org, "s-"+id.String()[:8], version, ct)
}

func (w *secretsWorld) use(device uuid.UUID, resource string, ids ...uuid.UUID) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if ids == nil {
		delete(w.uses, device)
		return
	}
	w.uses[device] = map[string][]uuid.UUID{resource: ids}
}

func (w *secretsWorld) droppedOf(device uuid.UUID) []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.dropped[device])
}

// keyedDevice is an active v2 device with agent and a fresh encryption key; it returns the private key.
func (w *secretsWorld) keyedDevice(agent string) (uuid.UUID, []byte) {
	w.t.Helper()
	d := w.v2Device("{1,2}")
	w.exec("UPDATE device_status SET agent_version = $2 WHERE device_id = $1", d, agent)
	return d, w.rekey(d)
}

func (w *secretsWorld) rekey(d uuid.UUID) []byte {
	w.t.Helper()
	private, public, err := secretbox.GenerateKey()
	if err != nil {
		w.t.Fatal(err)
	}
	w.exec("UPDATE device SET secrets_public_key = $2, secrets_key_updated_at = now() WHERE id = $1", d, public)
	return private
}

func (w *secretsWorld) sealedRows(d uuid.UUID) int {
	w.t.Helper()
	var n int
	if err := w.super.QueryRow(context.Background(), "SELECT count(*) FROM device_sealed_secret WHERE device_id = $1", d).Scan(&n); err != nil {
		w.t.Fatal(err)
	}
	return n
}

func open(t *testing.T, b *bundle.Bundle, private []byte, id uuid.UUID) (string, error) {
	t.Helper()
	plain, err := bundle.OpenSecret(b, private, id.String())
	return string(plain), err
}

// TestSealedSecretsCache is plan M22 decision 21: the sealed value is reused while the secret's version and the
// device's key are unchanged, so a second compile publishes nothing; a new value or a new device key publishes a
// bundle with another ciphertext that opens to the stored value with the device's key and with no other key.
func TestSealedSecretsCache(t *testing.T) {
	w := newSecretsWorld(t)
	sid := uuid.New()
	w.store(sid, 1, "first-marker-value")
	d, private := w.keyedDevice(compiler.SecretsAgent)
	other, otherKey := w.keyedDevice(compiler.SecretsAgent)
	w.use(d, "network:wifi:office", sid)
	w.use(other, "network:wifi:office", sid)
	w.mustCompile(statechange.ScopeOrg, w.org)

	b := w.fetch(d)
	if len(b.Secrets) != 1 || b.Secrets[0].ID != sid.String() || b.Secrets[0].Version != 1 {
		t.Fatalf("secrets %+v", b.Secrets)
	}
	if v, err := open(t, b, private, sid); err != nil || v != "first-marker-value" {
		t.Fatalf("open with the device's key = %q, %v", v, err)
	}
	if _, err := open(t, b, otherKey, sid); !errors.Is(err, secretbox.ErrOpen) {
		t.Fatalf("open with another device's key: %v", err)
	}
	if ob := w.fetch(other); ob.Secrets[0].Ciphertext == b.Secrets[0].Ciphertext {
		t.Fatal("two devices got the same ciphertext")
	}
	if n := w.sealedRows(d); n != 1 {
		t.Fatalf("%d cache rows", n)
	}
	decrypts := w.transit.decrypts()
	if decrypts != 1 {
		t.Fatalf("%d decryptions for one secret in one round, want 1", decrypts)
	}

	seq := w.version(d)
	w.mustCompile(statechange.ScopeDevice, d)
	if got := w.version(d); got != seq {
		t.Fatalf("an unchanged device was published again: %d -> %d", seq, got)
	}
	if got := w.transit.decrypts(); got != decrypts {
		t.Fatalf("a cache hit decrypted (%d -> %d)", decrypts, got)
	}

	w.store(sid, 2, "second-marker-value")
	w.mustCompile(statechange.ScopeDevice, d)
	b2 := w.fetch(d)
	if w.version(d) != seq+1 || b2.Secrets[0].Version != 2 || b2.Secrets[0].Ciphertext == b.Secrets[0].Ciphertext {
		t.Fatalf("after a rotation: seq %d, secrets %+v", w.version(d), b2.Secrets)
	}
	if v, err := open(t, b2, private, sid); err != nil || v != "second-marker-value" {
		t.Fatalf("open the rotated value = %q, %v", v, err)
	}

	private = w.rekey(d)
	w.mustCompile(statechange.ScopeDevice, d)
	b3 := w.fetch(d)
	if w.version(d) != seq+2 || b3.Secrets[0].Ciphertext == b2.Secrets[0].Ciphertext {
		t.Fatalf("after a key change: seq %d, secrets %+v", w.version(d), b3.Secrets)
	}
	if v, err := open(t, b3, private, sid); err != nil || v != "second-marker-value" {
		t.Fatalf("open with the new key = %q, %v", v, err)
	}

	w.use(d, "")
	w.mustCompile(statechange.ScopeDevice, d)
	if b4 := w.fetch(d); len(b4.Secrets) != 0 {
		t.Fatalf("a secret no resource names stayed: %+v", b4.Secrets)
	}
	if n := w.sealedRows(d); n != 0 {
		t.Fatalf("%d cache rows after the reference went away", n)
	}
	if n := w.sealedRows(other); n != 1 {
		t.Fatalf("the other device lost its row: %d", n)
	}
}

// TestSecretsUnsupported is plan M22 decision 23: a device without a key or with an agent before secretsAgent gets no
// resource that names a secret and the warning secrets_unsupported for it.
func TestSecretsUnsupported(t *testing.T) {
	w := newSecretsWorld(t)
	sid := uuid.New()
	w.store(sid, 1, "marker-value")
	old, _ := w.keyedDevice("0.1.0-alpha.12")
	keyless := w.v2Device("{1,2}")
	for _, d := range []uuid.UUID{old, keyless} {
		w.use(d, "network:wifi:office", sid)
	}
	w.mustCompile(statechange.ScopeOrg, w.org)
	for name, d := range map[string]uuid.UUID{"old agent": old, "no key": keyless} {
		if b := w.fetch(d); len(b.Secrets) != 0 {
			t.Errorf("%s: secrets %+v", name, b.Secrets)
		}
		if got := w.droppedOf(d); !slices.Equal(got, []string{"network:wifi:office"}) {
			t.Errorf("%s: dropped %v", name, got)
		}
		ws := w.warnings(d)
		if len(ws) != 1 || ws[0].code != compiler.WarningSecretsUnsupported || ws[0].params["resource_id"] != "network:wifi:office" {
			t.Errorf("%s: warnings %+v", name, ws)
		}
	}
	if n := w.transit.decrypts(); n != 0 {
		t.Fatalf("%d decryptions for devices that get no secret", n)
	}
}

// TestSecretsSealFailure: a device that reported a key no value can be sealed to (an all-zero, low-order X25519 point)
// loses the resources that name a secret, with secrets_key_invalid, and the compile of the other devices is untouched
// (PDK-1185 security review, finding Low 2).
func TestSecretsSealFailure(t *testing.T) {
	w := newSecretsWorld(t)
	sid := uuid.New()
	w.store(sid, 1, "marker-value")
	bad := w.v2Device("{1,2}")
	w.exec("UPDATE device SET secrets_public_key = $2 WHERE id = $1", bad, make([]byte, 32))
	good, private := w.keyedDevice(compiler.SecretsAgent)
	w.use(bad, "network:wifi:office", sid)
	w.use(good, "network:wifi:office", sid)
	if err := w.compile(statechange.ScopeOrg, w.org); err != nil {
		t.Fatalf("a seal failure for one device failed the compile: %v", err)
	}
	if b := w.fetch(bad); len(b.Secrets) != 0 {
		t.Fatalf("bad key: secrets %+v", b.Secrets)
	}
	ws := w.warnings(bad)
	if len(ws) != 1 || ws[0].code != compiler.WarningSecretsKeyInvalid || ws[0].params["resource_id"] != "network:wifi:office" {
		t.Fatalf("bad key: warnings %+v", ws)
	}
	if n := w.sealedRows(bad); n != 0 {
		t.Fatalf("bad key: %d cache rows", n)
	}
	if v, err := open(t, w.fetch(good), private, sid); err != nil || v != "marker-value" {
		t.Fatalf("the other device: %q, %v", v, err)
	}
}
