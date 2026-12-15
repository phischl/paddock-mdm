package compiler

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"slices"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/pkg/bundle"
	"github.com/phischl/paddock-mdm/pkg/secretbox"
	"github.com/phischl/paddock-mdm/server/internal/adapters/postgres/pgstore"
	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/buildinfo"
	"github.com/phischl/paddock-mdm/server/internal/platform/bao"
)

// secretsAgent is the first agent release that reads Bundle.Secrets and refuses a bundle with a dangling secret
// reference (plan M22 decision 23). An older agent would apply a resource without its secret, so it gets none.
const secretsAgent = "0.1.0-alpha.13" //nolint:gosec // an agent version, not a credential

// Compile warning codes of the configuration secrets (plan M22 decision 23). params: resource_id.
const (
	// WarningSecretsUnsupported: the device has reported no encryption key or its agent is older than secretsAgent, so a
	// resource that names a secret is left out.
	WarningSecretsUnsupported = "secrets_unsupported" //nolint:gosec // a warning code, not a credential
	// WarningSecretsKeyInvalid: a secret cannot be sealed to the key the device reported (a low-order X25519 point, for
	// example), so the resources that name it are left out; the other devices are not affected (PDK-1185 security
	// review).
	WarningSecretsKeyInvalid = "secrets_key_invalid" //nolint:gosec // a warning code, not a credential
)

// secretUse is a rendered resource that names configuration secrets. drop removes it from the bundle when the device
// cannot receive its secrets.
type secretUse struct {
	resource string
	secrets  []uuid.UUID
	drop     func()
}

// bundleSecretUses returns the resources of b that name a configuration secret: the Wi-Fi and WireGuard profiles of
// the network section (plan M22 decision 22).
func bundleSecretUses(_ uuid.UUID, b *bundle.Bundle) []secretUse { return networkSecretUses(b) }

// orgSecrets are an organization's configuration secrets and the sealed values of the compiled devices, from the
// compile's snapshot, plus the values decrypted during the compile round; wipe clears those after the round.
type orgSecrets struct {
	stored map[uuid.UUID]pgstore.ListConfigSecretsForCompileRow
	sealed map[uuid.UUID]map[uuid.UUID]pgstore.ListDeviceSealedSecretsRow
	plain  map[uuid.UUID][]byte
}

func loadSecrets(ctx context.Context, q *pgstore.Queries, ids []uuid.UUID) (*orgSecrets, error) {
	stored, err := q.ListConfigSecretsForCompile(ctx)
	if err != nil {
		return nil, fmt.Errorf("list config secrets: %w", err)
	}
	s := &orgSecrets{stored: make(map[uuid.UUID]pgstore.ListConfigSecretsForCompileRow, len(stored)),
		sealed: map[uuid.UUID]map[uuid.UUID]pgstore.ListDeviceSealedSecretsRow{}, plain: map[uuid.UUID][]byte{}}
	for _, r := range stored {
		s.stored[r.ID] = r
	}
	if len(stored) == 0 {
		return s, nil
	}
	sealed, err := q.ListDeviceSealedSecrets(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("list sealed secrets: %w", err)
	}
	for _, r := range sealed {
		if s.sealed[r.DeviceID] == nil {
			s.sealed[r.DeviceID] = map[uuid.UUID]pgstore.ListDeviceSealedSecretsRow{}
		}
		s.sealed[r.DeviceID][r.SecretID] = r
	}
	return s, nil
}

// wipe zeroes every value decrypted in the round.
func (s *orgSecrets) wipe() {
	if s == nil {
		return
	}
	for id, p := range s.plain {
		clear(p)
		delete(s.plain, id)
	}
}

// sealedSecrets are the secrets of one device's bundle: the list, the cache rows to write with the bundle, the IDs
// whose rows the bundle keeps (every other row of the device is deleted with it) and the warnings.
type sealedSecrets struct {
	list     []bundle.Secret
	writes   []pgstore.UpsertDeviceSealedSecretParams
	keep     []uuid.UUID
	warnings []compileWarning
}

// sealSecrets seals the secrets that uses name to the device's key (plan M22 decisions 21 and 23). A device without a
// key or with an agent older than secretsAgent gets none: each use is dropped with secrets_unsupported. A secret is
// taken from the cache while its version and the device key's SHA-256 match the cached row, else decrypted through
// Transit and sealed anew. A secret that cannot be sealed to the device's key drops its uses with secrets_key_invalid
// and never fails the compile of other devices; a Transit failure does fail the round, which the consumer retries.
func (c *Compiler) sealSecrets(ctx context.Context, org uuid.UUID, t compileTarget, uses []secretUse, s *orgSecrets) (sealedSecrets, error) {
	var out sealedSecrets
	if len(uses) == 0 {
		return out, nil
	}
	if len(t.secretsKey) != secretbox.KeySize || buildinfo.OlderRelease(t.agent, secretsAgent) {
		for _, u := range uses {
			out.warnings = append(out.warnings, resourceWarning(WarningSecretsUnsupported, u.resource))
			u.drop()
		}
		return out, nil
	}
	sum := sha256.Sum256(t.secretsKey)
	keyHash := hex.EncodeToString(sum[:])
	sealed := map[uuid.UUID]bundle.Secret{}
	failed := map[uuid.UUID]bool{}
	for _, u := range uses {
		for _, id := range u.secrets {
			if _, done := sealed[id]; done || failed[id] {
				continue
			}
			sec, write, err := c.sealOne(ctx, org, t, id, keyHash, s)
			var keyErr *sealKeyError
			switch {
			case errors.As(err, &keyErr):
				slog.WarnContext(ctx, "a configuration secret cannot be sealed to the device's key; its resources are left out",
					"device_id", t.id, "secret_id", id, "error", keyErr.err)
				failed[id] = true
				continue
			case err != nil:
				return sealedSecrets{}, err
			}
			sealed[id] = sec
			if write != nil {
				out.writes = append(out.writes, *write)
			}
		}
	}
	carried := map[uuid.UUID]bool{}
	for _, u := range uses {
		if slices.ContainsFunc(u.secrets, func(id uuid.UUID) bool { return failed[id] }) {
			out.warnings = append(out.warnings, resourceWarning(WarningSecretsKeyInvalid, u.resource))
			u.drop()
			continue
		}
		for _, id := range u.secrets {
			carried[id] = true
		}
	}
	out.keep = []uuid.UUID{}
	for id := range carried {
		out.list = append(out.list, sealed[id])
		out.keep = append(out.keep, id)
	}
	out.writes = slices.DeleteFunc(out.writes, func(w pgstore.UpsertDeviceSealedSecretParams) bool { return !carried[w.SecretID] })
	slices.SortFunc(out.list, func(a, b bundle.Secret) int {
		switch {
		case a.ID < b.ID:
			return -1
		case a.ID > b.ID:
			return 1
		}
		return 0
	})
	return out, nil
}

// sealKeyError is a failure of secretbox.Seal: the device's key, not the server, is at fault.
type sealKeyError struct{ err error }

func (e *sealKeyError) Error() string { return e.err.Error() }

// sealOne returns the sealed secret id for the device and, on a cache miss, the cache row to write with the bundle.
func (c *Compiler) sealOne(ctx context.Context, org uuid.UUID, t compileTarget, id uuid.UUID, keyHash string, s *orgSecrets) (
	bundle.Secret, *pgstore.UpsertDeviceSealedSecretParams, error,
) {
	stored, ok := s.stored[id]
	if !ok {
		return bundle.Secret{}, nil, fmt.Errorf("configuration secret %s is not in the compile's snapshot", id)
	}
	// The additional data binds the canonical lower-case UUID text, which the agent's bundle.OpenSecret uses too.
	secretID, deviceID := id.String(), t.id.String()
	if row, hit := s.sealed[t.id][id]; hit && row.SecretVersion == stored.Version && row.DeviceKeySha256 == keyHash {
		return bundle.Secret{ID: secretID, Version: stored.Version, Enc: base64.StdEncoding.EncodeToString(row.Enc),
			Ciphertext: base64.StdEncoding.EncodeToString(row.Ciphertext)}, nil, nil
	}
	plain, ok := s.plain[id]
	if !ok {
		if c.cfg.Secrets == nil {
			return bundle.Secret{}, nil, errors.New("no Transit client for config-secrets configured")
		}
		var err error
		plain, err = c.cfg.Secrets.DecryptContext(ctx, app.ConfigSecretsKey, org, bao.ConfigSecretField(id), stored.Ciphertext)
		if err != nil {
			return bundle.Secret{}, nil, fmt.Errorf("decrypt configuration secret %s: %w", id, err)
		}
		s.plain[id] = plain
	}
	enc, ct, err := secretbox.Seal(t.secretsKey, deviceID, secretID, stored.Version, plain)
	if err != nil {
		return bundle.Secret{}, nil, &sealKeyError{err: err}
	}
	write := &pgstore.UpsertDeviceSealedSecretParams{DeviceID: t.id, SecretID: id, OrganizationID: org,
		SecretVersion: stored.Version, DeviceKeySha256: keyHash, Enc: enc, Ciphertext: ct}
	return bundle.Secret{ID: secretID, Version: stored.Version, Enc: base64.StdEncoding.EncodeToString(enc),
		Ciphertext: base64.StdEncoding.EncodeToString(ct)}, write, nil
}

func resourceWarning(code, resource string) compileWarning {
	return compileWarning{code: code, params: map[string]any{"resource_id": resource}}
}

// recordSealed writes the cache rows of a committed bundle and deletes the device's rows of every secret it no longer
// carries, in the bundle's transaction.
func recordSealed(ctx context.Context, q *pgstore.Queries, r rendered) error {
	for _, w := range r.sealed.writes {
		if err := q.UpsertDeviceSealedSecret(ctx, w); err != nil {
			return fmt.Errorf("store sealed secret: %w", err)
		}
	}
	keep := r.sealed.keep
	if keep == nil {
		keep = []uuid.UUID{}
	}
	return q.DeleteDeviceSealedSecretsExcept(ctx, pgstore.DeleteDeviceSealedSecretsExceptParams{DeviceID: r.device, Keep: keep})
}
