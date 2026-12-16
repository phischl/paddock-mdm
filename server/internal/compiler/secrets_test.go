package compiler_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	amqp "github.com/rabbitmq/amqp091-go"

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
	// down makes every decryption of these organizations fail as an unreachable OpenBao would.
	down map[uuid.UUID]bool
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
	if f.down[org] {
		return nil, errors.New("bao: decrypt: dial tcp: connection refused")
	}
	e, ok := f.values[ciphertext]
	if !ok || key != app.ConfigSecretsKey || e.org != org || e.field != field {
		return nil, fmt.Errorf("bao: decrypt: %w: bound to another context", bao.ErrRefused)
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
	carried map[uuid.UUID]map[string]json.RawMessage
}

func newSecretsWorld(t *testing.T) *secretsWorld {
	t.Helper()
	tr := &fakeTransit{values: map[string]transitEntry{}, down: map[uuid.UUID]bool{}}
	w := &secretsWorld{world: newWorldConfig(t, func(c *compiler.Config) { c.Secrets = tr }), transit: tr,
		uses: map[uuid.UUID]map[string][]uuid.UUID{}, dropped: map[uuid.UUID][]string{},
		carried: map[uuid.UUID]map[string]json.RawMessage{}}
	w.wire()
	return w
}

// wire makes the world's compiler name the secrets of w.uses; a restarted compiler needs it again.
func (w *secretsWorld) wire() {
	w.comp.SetSecretUses(func(device uuid.UUID) map[string][]uuid.UUID {
		w.mu.Lock()
		defer w.mu.Unlock()
		return w.uses[device]
	}, func(device uuid.UUID, resource string) {
		w.mu.Lock()
		defer w.mu.Unlock()
		w.dropped[device] = append(w.dropped[device], resource)
	}, func(device uuid.UUID, resource string, prev json.RawMessage) {
		w.mu.Lock()
		defer w.mu.Unlock()
		if w.carried[device] == nil {
			w.carried[device] = map[string]json.RawMessage{}
		}
		w.carried[device][resource] = prev
	})
}

// reset forgets what the previous compiles dropped and carried.
func (w *secretsWorld) reset() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.dropped = map[uuid.UUID][]string{}
	w.carried = map[uuid.UUID]map[string]json.RawMessage{}
}

// carriedOf is what the compiles since the last reset carried for device: resource ID to the stored copy.
func (w *secretsWorld) carriedOf(device uuid.UUID) map[string]json.RawMessage {
	w.mu.Lock()
	defer w.mu.Unlock()
	return maps.Clone(w.carried[device])
}

// copyOf is the stored copy of a device's published resource (spec and secret IDs), or ok false without one.
func (w *secretsWorld) copyOf(device uuid.UUID, resource string) (spec string, ids []uuid.UUID, ok bool) {
	w.t.Helper()
	err := w.super.QueryRow(context.Background(), `SELECT spec::text, secret_ids FROM device_published_secret_use
		WHERE device_id = $1 AND resource_id = $2`, device, resource).Scan(&spec, &ids)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil, false
	}
	if err != nil {
		w.t.Fatal(err)
	}
	return spec, ids, true
}

// setDown makes Transit unreachable for org, or reachable again.
func (w *secretsWorld) setDown(org uuid.UUID, down bool) {
	w.transit.mu.Lock()
	defer w.transit.mu.Unlock()
	w.transit.down[org] = down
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

// TestSecretsUnavailable: a secret Transit refuses to decrypt, or one missing from the compile's snapshot, leaves out only
// the resources that name it, with secrets_unavailable, on every device that names it; the round succeeds, the other
// resources keep their secrets, no cache row is written for it and a failed decryption is tried once per round.
func TestSecretsUnavailable(t *testing.T) {
	w := newSecretsWorld(t)
	good, refused, missing := uuid.New(), uuid.New(), uuid.New()
	w.store(good, 1, "good-marker-value")
	w.exec(`INSERT INTO config_secret (id, organization_id, name, ciphertext) VALUES ($1, $2, 'refused', 'vault:v1:not-for-this-context')`,
		refused, w.org)
	d1, private := w.keyedDevice(compiler.SecretsAgent)
	d2, _ := w.keyedDevice(compiler.SecretsAgent)
	for _, d := range []uuid.UUID{d1, d2} {
		w.mu.Lock()
		w.uses[d] = map[string][]uuid.UUID{"network:wifi:a-good": {good}, "network:wifi:b-refused": {good, refused},
			"network:wifi:c-missing": {missing}}
		w.mu.Unlock()
	}
	if err := w.compile(statechange.ScopeOrg, w.org); err != nil {
		t.Fatalf("an unreadable secret failed the round: %v", err)
	}
	for _, d := range []uuid.UUID{d1, d2} {
		b := w.fetch(d)
		if len(b.Secrets) != 1 || b.Secrets[0].ID != good.String() {
			t.Fatalf("secrets %+v", b.Secrets)
		}
		if got := w.droppedOf(d); !slices.Equal(got, []string{"network:wifi:b-refused", "network:wifi:c-missing"}) {
			t.Fatalf("dropped %v", got)
		}
		ws := w.warnings(d)
		if len(ws) != 2 || ws[0].code != compiler.WarningSecretsUnavailable || ws[1].code != compiler.WarningSecretsUnavailable {
			t.Fatalf("warnings %+v", ws)
		}
		if n := w.sealedRows(d); n != 1 {
			t.Fatalf("%d cache rows, want only the good secret's", n)
		}
	}
	if v, err := open(t, w.fetch(d1), private, good); err != nil || v != "good-marker-value" {
		t.Fatalf("the good secret: %q, %v", v, err)
	}
	if n := w.transit.decrypts(); n != 2 {
		t.Fatalf("%d decryptions, want one per secret in the round", n)
	}
}

// TestSecretsTruncated: a device whose resources name more secrets than bundle.MaxSecrets keeps the resources in
// resource ID order up to the bound; the next one is left out with secrets_truncated, so the agent never receives a
// bundle it refuses.
func TestSecretsTruncated(t *testing.T) {
	w := newSecretsWorld(t)
	d, _ := w.keyedDevice(compiler.SecretsAgent)
	uses := map[string][]uuid.UUID{}
	for i := range bundle.MaxSecrets + 1 {
		id := uuid.New()
		w.store(id, 1, fmt.Sprintf("value-%d", i))
		uses[fmt.Sprintf("network:wifi:r-%03d", i)] = []uuid.UUID{id}
	}
	w.mu.Lock()
	w.uses[d] = uses
	w.mu.Unlock()
	w.mustCompile(statechange.ScopeDevice, d)
	if b := w.fetch(d); len(b.Secrets) != bundle.MaxSecrets {
		t.Fatalf("%d secrets, want %d", len(b.Secrets), bundle.MaxSecrets)
	}
	last := fmt.Sprintf("network:wifi:r-%03d", bundle.MaxSecrets)
	if got := w.droppedOf(d); !slices.Equal(got, []string{last}) {
		t.Fatalf("dropped %v, want [%s]", got, last)
	}
	ws := w.warnings(d)
	if len(ws) != 1 || ws[0].code != compiler.WarningSecretsTruncated || ws[0].params["resource_id"] != last {
		t.Fatalf("warnings %+v", ws)
	}
}

// TestSecretsTransientFailure (decisions-alpha13 §M22): a Transit failure that may pass on a retry fails the round;
// the device keeps its published bundle and its cache row, and the next round after recovery publishes the new value.
func TestSecretsTransientFailure(t *testing.T) {
	w := newSecretsWorld(t)
	sid := uuid.New()
	w.store(sid, 1, "first-marker-value")
	d, private := w.keyedDevice(compiler.SecretsAgent)
	w.use(d, "carry:network:wifi:office", sid)
	w.mustCompile(statechange.ScopeDevice, d)
	seq := w.version(d)
	before := w.fetch(d).Secrets

	w.store(sid, 2, "second-marker-value")
	w.transit.mu.Lock()
	w.transit.down[w.org] = true
	w.transit.mu.Unlock()
	if err := w.compile(statechange.ScopeDevice, d); err == nil {
		t.Fatal("a Transit outage did not fail the round")
	}
	if got := w.version(d); got != seq || !slices.Equal(w.fetch(d).Secrets, before) {
		t.Fatalf("the bundle moved during the outage: seq %d -> %d", seq, got)
	}
	var version int64
	if err := w.super.QueryRow(context.Background(), "SELECT secret_version FROM device_sealed_secret WHERE device_id = $1", d).Scan(&version); err != nil || version != 1 {
		t.Fatalf("cache row version %d, %v; want the old row only", version, err)
	}

	w.transit.mu.Lock()
	w.transit.down[w.org] = false
	w.transit.mu.Unlock()
	w.mustCompile(statechange.ScopeDevice, d)
	if got := w.version(d); got != seq+1 {
		t.Fatalf("after recovery seq %d, want %d", got, seq+1)
	}
	if v, err := open(t, w.fetch(d), private, sid); err != nil || v != "second-marker-value" {
		t.Fatalf("after recovery: %q, %v", v, err)
	}
}

// refusedSecret stores a secret whose ciphertext Transit refuses to decrypt (secrets_unavailable).
func (w *secretsWorld) refusedSecret() uuid.UUID {
	w.t.Helper()
	id := uuid.New()
	w.exec(`INSERT INTO config_secret (id, organization_id, name, ciphertext) VALUES ($1, $2, $3, 'vault:v1:refused')`,
		id, w.org, "r-"+id.String()[:8])
	return id
}

// carriedSince is the created_at of the device's secrets_carried warning for resource.
func (w *secretsWorld) carriedSince(device uuid.UUID, resource string) time.Time {
	w.t.Helper()
	var at time.Time
	if err := w.super.QueryRow(context.Background(), `SELECT created_at FROM compile_warning
		WHERE device_id = $1 AND code = 'secrets_carried' AND params ->> 'resource_id' = $2`, device, resource).Scan(&at); err != nil {
		w.t.Fatal(err)
	}
	return at
}

// TestSecretsCarry is plan M22 decisions 87 to 89 and 91, with a test-only carrying use. Case (b): a resource the
// device's published bundle contains, whose secret can no longer be sealed, is carried as last published with its
// sealed secret and secrets_carried, while the rest of the bundle (here the managed host name) is published. Case (a):
// the same failure on a device that never had the resource drops it with the reason. A still-failing seal with
// otherwise unchanged inputs republishes nothing and keeps the warning's created_at; the fix publishes the current
// version and ends the carry.
func TestSecretsCarry(t *testing.T) {
	w := newSecretsWorld(t)
	sid := uuid.New()
	w.store(sid, 1, "first-marker-value")
	refused := w.refusedSecret()
	const res = "carry:network:wifi:office"
	d, private := w.keyedDevice(compiler.SecretsAgent)
	never, _ := w.keyedDevice(compiler.SecretsAgent)
	w.use(d, res, sid)
	w.mustCompile(statechange.ScopeOrg, w.org)
	published := w.fetch(d).Secrets
	firstSpec, ids, ok := w.copyOf(d, res)
	if !ok || !slices.Equal(ids, []uuid.UUID{sid}) || len(published) != 1 {
		t.Fatalf("copy after the first publish: %v %v %q, secrets %+v", ok, ids, firstSpec, published)
	}
	if _, _, ok := w.copyOf(never, res); ok {
		t.Fatal("a device without the resource has a copy")
	}

	// The profile now names a secret Transit refuses; the device's managed name changes in the same compile.
	w.use(d, res, refused)
	w.use(never, res, refused)
	w.exec("UPDATE device SET name = 'carried-host' WHERE id = $1", d)
	w.reset()
	w.mustCompile(statechange.ScopeOrg, w.org)
	b := w.fetch(d)
	if w.version(d) != 2 || b.Hostname == nil || b.Hostname.Name != "carried-host" {
		t.Fatalf("case (b): the rest of the bundle was not published: seq %d, hostname %+v", w.version(d), b.Hostname)
	}
	if !slices.Equal(b.Secrets, published) {
		t.Fatalf("case (b): secrets %+v, want the published %+v", b.Secrets, published)
	}
	if v, err := open(t, b, private, sid); err != nil || v != "first-marker-value" {
		t.Fatalf("case (b): the carried secret: %q, %v", v, err)
	}
	if got := w.carriedOf(d); len(got) != 1 || string(got[res]) != firstSpec || len(w.droppedOf(d)) != 0 {
		t.Fatalf("case (b): carried %v, dropped %v", got, w.droppedOf(d))
	}
	ws := w.warnings(d)
	if len(ws) != 1 || ws[0].code != compiler.WarningSecretsCarried || ws[0].params["resource_id"] != res ||
		ws[0].params["reason"] != compiler.WarningSecretsUnavailable {
		t.Fatalf("case (b): warnings %+v", ws)
	}
	if spec, ids, _ := w.copyOf(d, res); spec != firstSpec || !slices.Equal(ids, []uuid.UUID{sid}) || w.sealedRows(d) != 1 {
		t.Fatalf("case (b): copy %q %v, %d sealed rows", spec, ids, w.sealedRows(d))
	}
	if got := w.droppedOf(never); !slices.Equal(got, []string{res}) || len(w.carriedOf(never)) != 0 {
		t.Fatalf("case (a): dropped %v, carried %v", got, w.carriedOf(never))
	}
	if ws := w.warnings(never); len(ws) != 1 || ws[0].code != compiler.WarningSecretsUnavailable {
		t.Fatalf("case (a): warnings %+v", ws)
	}
	since := w.carriedSince(d, res)

	// Still failing, nothing else changed: the content is unchanged, nothing is published, the carry keeps its start.
	w.mustCompile(statechange.ScopeOrg, w.org)
	if w.version(d) != 2 {
		t.Fatalf("a still-failing seal republished: seq %d", w.version(d))
	}
	if got := w.carriedSince(d, res); !got.Equal(since) {
		t.Fatalf("the carry's created_at moved: %v -> %v", since, got)
	}

	// The fix: the secret can be sealed, the current version is published and the carry ends.
	w.store(refused, 2, "fixed-marker-value")
	w.mustCompile(statechange.ScopeOrg, w.org)
	b = w.fetch(d)
	if v, err := open(t, b, private, refused); err != nil || v != "fixed-marker-value" || len(b.Secrets) != 1 {
		t.Fatalf("after the fix: %q, %v, secrets %+v", v, err, b.Secrets)
	}
	if ws := w.warnings(d); len(ws) != 0 {
		t.Fatalf("after the fix: warnings %+v", ws)
	}
	if _, ids, _ := w.copyOf(d, res); !slices.Equal(ids, []uuid.UUID{refused}) || w.sealedRows(d) != 1 {
		t.Fatalf("after the fix: copy %v, %d sealed rows", ids, w.sealedRows(d))
	}
}

// TestSecretsCarryRules is plan M22 decision 87 and 89: what carries and what never does.
func TestSecretsCarryRules(t *testing.T) {
	const res = "carry:network:wifi:office"
	// published sets up a device that published res naming a fresh secret, and returns the device and the secret.
	published := func(w *secretsWorld) (uuid.UUID, uuid.UUID) {
		sid := uuid.New()
		w.store(sid, 1, "marker-value")
		d, _ := w.keyedDevice(compiler.SecretsAgent)
		w.use(d, res, sid)
		w.mustCompile(statechange.ScopeDevice, d)
		if len(w.fetch(d).Secrets) != 1 {
			t.Fatal("setup: the secret was not published")
		}
		w.reset()
		return d, sid
	}

	t.Run("old agent after an A/B rollback is never carried", func(t *testing.T) {
		w := newSecretsWorld(t)
		d, _ := published(w)
		w.exec("UPDATE device_status SET agent_version = '0.1.0-alpha.12' WHERE device_id = $1", d)
		w.mustCompile(statechange.ScopeDevice, d)
		if len(w.fetch(d).Secrets) != 0 || len(w.carriedOf(d)) != 0 || !slices.Equal(w.droppedOf(d), []string{res}) {
			t.Fatalf("secrets %+v, carried %v, dropped %v", w.fetch(d).Secrets, w.carriedOf(d), w.droppedOf(d))
		}
		if ws := w.warnings(d); len(ws) != 1 || ws[0].code != compiler.WarningSecretsUnsupported {
			t.Fatalf("warnings %+v", ws)
		}
		if _, _, ok := w.copyOf(d, res); ok || w.sealedRows(d) != 0 {
			t.Fatalf("copy %v, %d sealed rows after the drop", ok, w.sealedRows(d))
		}
	})

	t.Run("a missing key with a current agent carries", func(t *testing.T) {
		w := newSecretsWorld(t)
		d, _ := published(w)
		before := w.fetch(d).Secrets
		w.exec("UPDATE device SET secrets_public_key = NULL, name = 'keyless' WHERE id = $1", d)
		w.mustCompile(statechange.ScopeDevice, d)
		if b := w.fetch(d); !slices.Equal(b.Secrets, before) || len(w.carriedOf(d)) != 1 || b.Hostname == nil {
			t.Fatalf("secrets %+v, carried %v", b.Secrets, w.carriedOf(d))
		}
		if ws := w.warnings(d); len(ws) != 1 || ws[0].code != compiler.WarningSecretsCarried ||
			ws[0].params["reason"] != compiler.WarningSecretsUnsupported {
			t.Fatalf("warnings %+v", ws)
		}
	})

	// PDK-1186 security review 2: a carried value sealed to a key the device replaced is still carried, and the
	// warning says the device cannot open it.
	t.Run("a carried value sealed to a replaced key says key_changed", func(t *testing.T) {
		w := newSecretsWorld(t)
		d, _ := published(w)
		before := w.fetch(d).Secrets
		w.rekey(d)
		w.use(d, res, w.refusedSecret())
		w.exec("UPDATE device SET name = 'rekeyed' WHERE id = $1", d)
		w.mustCompile(statechange.ScopeDevice, d)
		if b := w.fetch(d); !slices.Equal(b.Secrets, before) || len(w.carriedOf(d)) != 1 {
			t.Fatalf("secrets %+v, carried %v", b.Secrets, w.carriedOf(d))
		}
		if ws := w.warnings(d); len(ws) != 1 || ws[0].code != compiler.WarningSecretsCarried || ws[0].params["reason"] != "key_changed" {
			t.Fatalf("warnings %+v", ws)
		}
	})

	t.Run("a missing sealed row drops", func(t *testing.T) {
		w := newSecretsWorld(t)
		d, _ := published(w)
		w.use(d, res, w.refusedSecret())
		w.exec("DELETE FROM device_sealed_secret WHERE device_id = $1", d)
		w.mustCompile(statechange.ScopeDevice, d)
		if len(w.fetch(d).Secrets) != 0 || len(w.carriedOf(d)) != 0 || !slices.Equal(w.droppedOf(d), []string{res}) {
			t.Fatalf("secrets %+v, carried %v, dropped %v", w.fetch(d).Secrets, w.carriedOf(d), w.droppedOf(d))
		}
		if ws := w.warnings(d); len(ws) != 1 || ws[0].code != compiler.WarningSecretsUnavailable {
			t.Fatalf("warnings %+v", ws)
		}
	})

	t.Run("a missing copy drops", func(t *testing.T) {
		w := newSecretsWorld(t)
		d, _ := published(w)
		w.use(d, res, w.refusedSecret())
		w.exec("DELETE FROM device_published_secret_use WHERE device_id = $1", d)
		w.mustCompile(statechange.ScopeDevice, d)
		if len(w.carriedOf(d)) != 0 || !slices.Equal(w.droppedOf(d), []string{res}) {
			t.Fatalf("carried %v, dropped %v", w.carriedOf(d), w.droppedOf(d))
		}
	})

	t.Run("a dropping use with a copy is not carried", func(t *testing.T) {
		w := newSecretsWorld(t)
		sid := uuid.New()
		w.store(sid, 1, "marker-value")
		d, _ := w.keyedDevice(compiler.SecretsAgent)
		w.use(d, "network:wifi:plain", sid)
		w.mustCompile(statechange.ScopeDevice, d)
		w.use(d, "network:wifi:plain", w.refusedSecret())
		w.mustCompile(statechange.ScopeDevice, d)
		if len(w.fetch(d).Secrets) != 0 || !slices.Equal(w.droppedOf(d), []string{"network:wifi:plain"}) {
			t.Fatalf("secrets %+v, dropped %v", w.fetch(d).Secrets, w.droppedOf(d))
		}
	})

	// The decision 21 exception: a carried resource keeps the published sealed row of its secret; a fresh resource that
	// names the same secret in the same compile seals it anew, which replaces the row and the bundle's one entry.
	t.Run("a fresh seal of a carried secret replaces it for both", func(t *testing.T) {
		w := newSecretsWorld(t)
		sid := uuid.New()
		w.store(sid, 1, "first-marker-value")
		d, private := w.keyedDevice(compiler.SecretsAgent)
		w.use(d, "carry:a", sid)
		w.mustCompile(statechange.ScopeDevice, d)
		w.reset()
		w.store(sid, 2, "second-marker-value")
		w.mu.Lock()
		w.uses[d] = map[string][]uuid.UUID{"carry:a": {sid, w.refusedSecret()}, "carry:b": {sid}}
		w.mu.Unlock()
		w.mustCompile(statechange.ScopeDevice, d)
		b := w.fetch(d)
		if len(b.Secrets) != 1 || b.Secrets[0].Version != 2 || len(w.carriedOf(d)) != 1 || w.carriedOf(d)["carry:a"] == nil {
			t.Fatalf("secrets %+v, carried %v", b.Secrets, w.carriedOf(d))
		}
		if v, err := open(t, b, private, sid); err != nil || v != "second-marker-value" {
			t.Fatalf("the shared secret: %q, %v", v, err)
		}
		var version int64
		if err := w.super.QueryRow(context.Background(), "SELECT secret_version FROM device_sealed_secret WHERE device_id = $1", d).Scan(&version); err != nil || version != 2 {
			t.Fatalf("sealed row version %d, %v", version, err)
		}
		for _, r := range []string{"carry:a", "carry:b"} {
			if _, ids, ok := w.copyOf(d, r); !ok || !slices.Contains(ids, sid) {
				t.Fatalf("copy of %s: %v %v", r, ok, ids)
			}
		}
	})
}

// TestSecretsCarryBudget is plan M22 decision 87: carried uses take the secret budget first, so 256 carried
// resources and one new one publish a bundle of 256 secrets with the new one dropped as secrets_truncated, which is
// never carried. secrets_carried rows are outside maxDeviceWarnings.
func TestSecretsCarryBudget(t *testing.T) {
	w := newSecretsWorld(t)
	d, _ := w.keyedDevice(compiler.SecretsAgent)
	uses := map[string][]uuid.UUID{}
	for i := range bundle.MaxSecrets {
		id := uuid.New()
		w.store(id, 1, fmt.Sprintf("value-%d", i))
		uses[fmt.Sprintf("carry:r-%03d", i)] = []uuid.UUID{id}
	}
	w.mu.Lock()
	w.uses[d] = uses
	w.mu.Unlock()
	w.mustCompile(statechange.ScopeDevice, d)
	before := w.fetch(d).Secrets
	if len(before) != bundle.MaxSecrets {
		t.Fatalf("setup: %d secrets", len(before))
	}

	// The key is gone (carried with secrets_unsupported); a new resource with a new secret and many dropping resources
	// join, and the managed name changes so the bundle is published.
	w.reset()
	newID := uuid.New()
	w.store(newID, 1, "new-value")
	w.mu.Lock()
	w.uses[d]["carry:a-new"] = []uuid.UUID{newID}
	for i := range 110 {
		w.uses[d][fmt.Sprintf("network:drop-%03d", i)] = []uuid.UUID{uuid.New()}
	}
	w.mu.Unlock()
	w.exec("UPDATE device SET secrets_public_key = NULL, name = 'budget' WHERE id = $1", d)
	w.mustCompile(statechange.ScopeDevice, d)
	b := w.fetch(d)
	if b.Hostname == nil || !slices.Equal(b.Secrets, before) || len(w.carriedOf(d)) != bundle.MaxSecrets {
		t.Fatalf("%d secrets, %d carried, hostname %+v", len(b.Secrets), len(w.carriedOf(d)), b.Hostname)
	}
	var truncated, carried, other int
	for _, ws := range w.warnings(d) {
		switch {
		case ws.code == compiler.WarningSecretsTruncated && ws.params["resource_id"] == "carry:a-new":
			truncated++
		case ws.code == compiler.WarningSecretsCarried:
			carried++
		default:
			other++
		}
	}
	if truncated != 1 || carried != bundle.MaxSecrets || other != 99 {
		t.Fatalf("stored warnings: truncated %d, carried %d, other %d", truncated, carried, other)
	}
}

// ackRecorder records what the consumer did with each delivery.
type ackRecorder struct {
	mu      sync.Mutex
	acked   map[uint64]bool
	requeue map[uint64]bool
}

func (a *ackRecorder) Ack(tag uint64, _ bool) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.acked[tag] = true
	return nil
}

func (a *ackRecorder) Nack(tag uint64, _ bool, requeue bool) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.requeue[tag] = requeue
	return nil
}

func (a *ackRecorder) Reject(tag uint64, requeue bool) error { return a.Nack(tag, false, requeue) }

// TestFailedOrganizationDoesNotBlockOthers (decisions-alpha13 §M24 option d): an organization whose compile fails
// (OpenBao unreachable for its secrets) becomes dirty in the queue's consumer and its state changes are acknowledged.
// Across batches the other organization's state changes are compiled and acknowledged at once; the dirty organization
// is not attempted before its pause ends, is recompiled as a whole when it does, backs off further while it keeps
// failing and is published once OpenBao is back. Nothing is ever requeued or left unacknowledged.
func TestFailedOrganizationDoesNotBlockOthers(t *testing.T) {
	ctx := context.Background()
	w := newSecretsWorld(t)
	sid := uuid.New()
	w.store(sid, 1, "marker-value")
	d, private := w.keyedDevice(compiler.SecretsAgent)
	w.use(d, "network:wifi:office", sid)
	other := w.otherOrg()
	otherDevs := []uuid.UUID{w.deviceIn(other), w.deviceIn(other), w.deviceIn(other)}
	w.setDown(w.org, true)

	clock := time.Now()
	st := compiler.NewConsumerState(func() time.Time { return clock })
	rec := &ackRecorder{acked: map[uint64]bool{}, requeue: map[uint64]bool{}}
	tag := uint64(0)
	delivery := func(ev statechange.Event) amqp.Delivery {
		body, err := json.Marshal(ev)
		if err != nil {
			t.Fatal(err)
		}
		tag++
		return amqp.Delivery{Acknowledger: rec, DeliveryTag: tag, Body: body}
	}
	failing := statechange.Event{OrganizationID: w.org, Scope: statechange.ScopeDevice, ID: d}
	otherEvent := func(i int) statechange.Event {
		return statechange.Event{OrganizationID: other, Scope: statechange.ScopeDevice, ID: otherDevs[i]}
	}
	allAcked := func(step string) {
		t.Helper()
		for i := uint64(1); i <= tag; i++ {
			if !rec.acked[i] {
				t.Fatalf("%s: delivery %d not acknowledged (acked %v)", step, i, rec.acked)
			}
		}
		if len(rec.requeue) != 0 {
			t.Fatalf("%s: requeued %v", step, rec.requeue)
		}
	}

	// Batch 1: the failing organization becomes dirty; the other one is published. Both are acknowledged.
	if err := w.comp.Process(ctx, st, []amqp.Delivery{delivery(failing), delivery(otherEvent(0))}); err != nil {
		t.Fatal(err)
	}
	allAcked("batch 1")
	if st.Dirty() != 1 || w.version(otherDevs[0]) != 1 || w.version(d) != 0 {
		t.Fatalf("batch 1: dirty %d, other seq %d, failing seq %d", st.Dirty(), w.version(otherDevs[0]), w.version(d))
	}
	calls := w.transit.decrypts()

	// Batch 2, inside the pause: the dirty organization is not attempted (no decryption), its new state changes are
	// acknowledged into its one entry, and the other organization's next device is published at once.
	if err := w.comp.Process(ctx, st, []amqp.Delivery{delivery(failing),
		delivery(statechange.Event{OrganizationID: w.org, Scope: statechange.ScopeOrg, ID: w.org}), delivery(otherEvent(1))}); err != nil {
		t.Fatal(err)
	}
	allAcked("batch 2")
	if st.Dirty() != 1 || w.version(otherDevs[1]) != 1 || w.transit.decrypts() != calls {
		t.Fatalf("batch 2: dirty %d, decryptions %d -> %d", st.Dirty(), calls, w.transit.decrypts())
	}
	if n := w.comp.ProcessDue(ctx, st); n != 0 {
		t.Fatalf("due inside the pause: %d", n)
	}

	// The pause ends with OpenBao still down: the organization is recompiled, fails again and waits twice as long.
	clock = clock.Add(compiler.RetryPause)
	if n := w.comp.ProcessDue(ctx, st); n != 1 || st.Dirty() != 1 || w.transit.decrypts() == calls {
		t.Fatalf("first retry: due %d, dirty %d", n, st.Dirty())
	}
	clock = clock.Add(compiler.RetryPause)
	if n := w.comp.ProcessDue(ctx, st); n != 0 {
		t.Fatalf("due inside the doubled pause: %d", n)
	}
	if err := w.comp.Process(ctx, st, []amqp.Delivery{delivery(otherEvent(2))}); err != nil {
		t.Fatal(err)
	}
	allAcked("batch 3")
	if w.version(otherDevs[2]) != 1 {
		t.Fatal("batch 3: the other organization was not published while the dirty one backs off")
	}

	// OpenBao is back: the next due recompile publishes the dirty organization and clears its entry.
	w.setDown(w.org, false)
	clock = clock.Add(compiler.RetryPause)
	if n := w.comp.ProcessDue(ctx, st); n != 1 || st.Dirty() != 0 || w.version(d) != 1 {
		t.Fatalf("after recovery: due %d, dirty %d, seq %d", n, st.Dirty(), w.version(d))
	}
	if v, err := open(t, w.fetch(d), private, sid); err != nil || v != "marker-value" {
		t.Fatalf("after recovery: %q, %v", v, err)
	}
	allAcked("after recovery")
}

// TestCrashedDirtyOrganizationRecompiledAtStart (decisions-alpha13 §M24 option d): the dirty set lives only in the
// consumer, so a crash loses it after its state changes were acknowledged. The first reconcile round of the restarted
// compiler recompiles every organization; an organization that still fails there neither holds back the others nor
// loses its recompile, which the next round retries until it succeeds.
func TestCrashedDirtyOrganizationRecompiledAtStart(t *testing.T) {
	ctx := context.Background()
	w := newSecretsWorld(t)
	sid := uuid.New()
	w.store(sid, 1, "marker-value")
	d, private := w.keyedDevice(compiler.SecretsAgent)
	w.use(d, "network:wifi:office", sid)
	// The other organization sorts after w.org (both are UUIDv7), so a reconcile that stopped at the first failure would
	// never reach it.
	other := w.otherOrg()
	otherDev := w.deviceIn(other)
	w.exec("INSERT INTO device_status (device_id, organization_id, schema_versions, agent_version) VALUES ($1, $2, '{1,2}', $3)",
		otherDev, other, compiler.SecretsAgent)
	w.rekey(otherDev)
	w.setDown(w.org, true)
	w.setDown(other, true)

	rec := &ackRecorder{acked: map[uint64]bool{}, requeue: map[uint64]bool{}}
	var batch []amqp.Delivery
	for i, ev := range []statechange.Event{{OrganizationID: w.org, Scope: statechange.ScopeDevice, ID: d},
		{OrganizationID: other, Scope: statechange.ScopeDevice, ID: otherDev}} {
		body, err := json.Marshal(ev)
		if err != nil {
			t.Fatal(err)
		}
		batch = append(batch, amqp.Delivery{Acknowledger: rec, DeliveryTag: uint64(i + 1), Body: body})
	}
	// The other organization fails too: a device of it that names a secret OpenBao cannot decrypt now.
	osid := uuid.New()
	w.storeIn(other, osid, "other-marker-value")
	w.use(otherDev, "network:wifi:office", osid)
	st := compiler.NewConsumerState(time.Now)
	if err := w.comp.Process(ctx, st, batch); err != nil {
		t.Fatal(err)
	}
	if !rec.acked[1] || !rec.acked[2] || st.Dirty() != 2 || w.version(d) != 0 || w.version(otherDev) != 0 {
		t.Fatalf("before the crash: acked %v, dirty %d", rec.acked, st.Dirty())
	}

	// The crash: the consumer state is gone, the state changes were acknowledged. The other organization is back
	// before the restart, w.org only later.
	w.restart(func(*compiler.Config) {})
	w.wire()
	w.setDown(other, false)
	if err := w.comp.Reconcile(ctx); err == nil {
		t.Fatal("the first round after the start succeeded although OpenBao is down for w.org")
	}
	if w.version(otherDev) != 1 || w.version(d) != 0 {
		t.Fatalf("first round: other seq %d, failing seq %d", w.version(otherDev), w.version(d))
	}
	w.setDown(w.org, false)
	if err := w.comp.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if v, err := open(t, w.fetch(d), private, sid); err != nil || v != "marker-value" || w.version(d) != 1 {
		t.Fatalf("second round: %q, %v, seq %d", v, err, w.version(d))
	}
	if w.version(otherDev) != 1 {
		t.Fatalf("the recovered organization was republished: seq %d", w.version(otherDev))
	}
}

// TestDirtyOrganizationSurvivesReconnect (PDK-1186 review 4): mq.Consumer.Run starts a new session after every
// reconnect, and an organization that was dirty when its session ended had its state changes acknowledged. The ending
// session hands it to the reconcile loop, whose next round recompiles it although the keys did not change.
func TestDirtyOrganizationSurvivesReconnect(t *testing.T) {
	ctx := context.Background()
	w := newSecretsWorld(t)
	sid := uuid.New()
	w.store(sid, 1, "first-marker-value")
	d, private := w.keyedDevice(compiler.SecretsAgent)
	w.use(d, "network:wifi:office", sid)
	if err := w.comp.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if w.version(d) != 1 {
		t.Fatalf("setup: seq %d", w.version(d))
	}

	// The value is replaced while OpenBao is down; the session compiles the state change, fails and ends.
	w.store(sid, 2, "second-marker-value")
	w.setDown(w.org, true)
	rec := &ackRecorder{acked: map[uint64]bool{}, requeue: map[uint64]bool{}}
	body, err := json.Marshal(statechange.Event{OrganizationID: w.org, Scope: statechange.ScopeOrg, ID: w.org})
	if err != nil {
		t.Fatal(err)
	}
	deliveries := make(chan amqp.Delivery, 1)
	deliveries <- amqp.Delivery{Acknowledger: rec, DeliveryTag: 1, Body: body}
	close(deliveries)
	if err := w.comp.HandlePriority(ctx, nil, deliveries); err == nil {
		t.Fatal("the session did not end with its channel")
	}
	if !rec.acked[1] || w.version(d) != 1 {
		t.Fatalf("session: acked %v, seq %d", rec.acked, w.version(d))
	}

	// After the reconnect OpenBao is back; the keys are unchanged, and the reconcile round still recompiles it.
	w.setDown(w.org, false)
	if err := w.comp.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if v, err := open(t, w.fetch(d), private, sid); err != nil || v != "second-marker-value" || w.version(d) != 2 {
		t.Fatalf("after the reconnect: %q, %v, seq %d", v, err, w.version(d))
	}
}

// TestDeleteDuringPublishSerializes (PDK-1186 review 4): a deletion holding the secret's lock (as
// ConfigSecrets.Delete does with LockConfigSecretForDelete) makes a compile that publishes the secret wait; once the deletion commits, the compile
// recompiles the device from a new snapshot, so no published copy names the deleted secret.
func TestDeleteDuringPublishSerializes(t *testing.T) {
	ctx := context.Background()
	w := newSecretsWorld(t)
	sid := uuid.New()
	w.store(sid, 1, "marker-value")
	d, _ := w.keyedDevice(compiler.SecretsAgent)
	w.use(d, "carry:network:wifi:office", sid)

	tx, err := w.super.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended('config_secret:' || CAST($1::uuid AS text), 0))", sid); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- w.compile(statechange.ScopeDevice, d) }()
	select {
	case err := <-done:
		t.Fatalf("the compile did not wait for the deletion: %v", err)
	case <-time.After(500 * time.Millisecond):
	}
	if _, err := tx.Exec(ctx, "DELETE FROM config_secret WHERE id = $1", sid); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("the compile after the deletion: %v", err)
	}
	if _, _, ok := w.copyOf(d, "carry:network:wifi:office"); ok {
		t.Fatal("a published copy names the deleted secret")
	}
	if b := w.fetch(d); len(b.Secrets) != 0 || !slices.Equal(w.droppedOf(d), []string{"carry:network:wifi:office"}) {
		t.Fatalf("secrets %+v, dropped %v", b.Secrets, w.droppedOf(d))
	}
}

// otherOrg creates a second organization; it sorts after w.org.
func (w *secretsWorld) otherOrg() uuid.UUID {
	w.t.Helper()
	other := uuid.Must(uuid.NewV7())
	w.exec("INSERT INTO organization (id, slug, name, status) VALUES ($1, $2, 'O', 'active')", other, "o"+other.String()[24:])
	return other
}

// deviceIn creates an active device in org.
func (w *secretsWorld) deviceIn(org uuid.UUID) uuid.UUID {
	w.t.Helper()
	d := uuid.Must(uuid.NewV7())
	w.exec("INSERT INTO device (id, organization_id, hostname, state) VALUES ($1, $2, 'h', 'active')", d, org)
	return d
}

// storeIn writes a secret of org at version 1 with value as Transit ciphertext.
func (w *secretsWorld) storeIn(org, id uuid.UUID, value string) {
	w.t.Helper()
	ct := "vault:v1:" + uuid.NewString()
	w.transit.mu.Lock()
	w.transit.values[ct] = transitEntry{org: org, field: bao.ConfigSecretField(id), value: value}
	w.transit.mu.Unlock()
	w.exec(`INSERT INTO config_secret (id, organization_id, name, version, ciphertext) VALUES ($1, $2, $3, 1, $4)`,
		id, org, "s-"+id.String()[:8], ct)
}
