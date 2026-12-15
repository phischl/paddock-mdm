package compiler

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"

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

// Compile warning codes of the configuration secrets (plan M22 decision 23). params: resource_id. Each leaves the
// resource out of the device's bundle and never fails the compile of the organization's other devices.
const (
	// WarningSecretsUnsupported: the device has reported no encryption key or its agent is older than secretsAgent, so a
	// resource that names a secret is left out.
	WarningSecretsUnsupported = "secrets_unsupported" //nolint:gosec // a warning code, not a credential
	// WarningSecretsKeyInvalid: a secret cannot be sealed to the key the device reported (a low-order X25519 point, for
	// example), so the resources that name it are left out (PDK-1185 security review).
	WarningSecretsKeyInvalid = "secrets_key_invalid" //nolint:gosec // a warning code, not a credential
	// WarningSecretsUnavailable: a secret could not be read for sealing (Transit refused or failed the decryption, or the
	// secret is not in the compile's snapshot), so the resources that name it are left out until the next compile.
	WarningSecretsUnavailable = "secrets_unavailable" //nolint:gosec // a warning code, not a credential
	// WarningSecretsTruncated: the resources of the device name more secrets than a bundle carries (bundle.MaxSecrets);
	// in resource ID order, a resource whose secrets would exceed the bound is left out.
	WarningSecretsTruncated = "secrets_truncated" //nolint:gosec // a warning code, not a credential
)

// secretUse is a rendered resource that names configuration secrets. drop removes it from the bundle when the device
// cannot receive its secrets.
type secretUse struct {
	resource string
	secrets  []uuid.UUID
	drop     func()
}

// bundleSecretUses returns the resources of b that name a configuration secret. No section names one yet; the network
// section adds its profiles here (plan M22 decision 22).
func bundleSecretUses(uuid.UUID, *bundle.Bundle) []secretUse { return nil }

// orgSecrets are an organization's configuration secrets and the sealed values of the compiled devices, from the
// compile's snapshot, plus the values decrypted during the compile round; wipe clears those after the round.
type orgSecrets struct {
	stored map[uuid.UUID]pgstore.ListConfigSecretsForCompileRow
	sealed map[uuid.UUID]map[uuid.UUID]pgstore.ListDeviceSealedSecretsRow
	plain  map[uuid.UUID][]byte
	// unreadable are the secrets whose decryption failed in the round.
	unreadable map[uuid.UUID]bool
}

func loadSecrets(ctx context.Context, q *pgstore.Queries, ids []uuid.UUID) (*orgSecrets, error) {
	stored, err := q.ListConfigSecretsForCompile(ctx)
	if err != nil {
		return nil, fmt.Errorf("list config secrets: %w", err)
	}
	s := &orgSecrets{stored: make(map[uuid.UUID]pgstore.ListConfigSecretsForCompileRow, len(stored)),
		sealed: map[uuid.UUID]map[uuid.UUID]pgstore.ListDeviceSealedSecretsRow{}, plain: map[uuid.UUID][]byte{},
		unreadable: map[uuid.UUID]bool{}}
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
// key or with an agent older than secretsAgent gets none: each use is dropped with secrets_unsupported. Uses are taken
// in resource ID order until their secrets would exceed bundle.MaxSecrets, the rest are dropped with
// secrets_truncated. A secret is taken from the cache while its version and the device key's SHA-256 match the cached
// row, else decrypted through Transit and sealed anew. A secret that cannot be sealed to the device's key drops its
// uses with secrets_key_invalid, one that cannot be read drops them with secrets_unavailable; neither writes a cache
// row nor fails the compile of other devices.
func (c *Compiler) sealSecrets(ctx context.Context, org uuid.UUID, t compileTarget, uses []secretUse, s *orgSecrets) sealedSecrets {
	var out sealedSecrets
	if len(uses) == 0 {
		return out
	}
	if len(t.secretsKey) != secretbox.KeySize || buildinfo.OlderRelease(t.agent, secretsAgent) {
		for _, u := range uses {
			out.warnings = append(out.warnings, resourceWarning(WarningSecretsUnsupported, u.resource))
			u.drop()
		}
		return out
	}
	uses = slices.SortedFunc(slices.Values(uses), func(a, b secretUse) int { return strings.Compare(a.resource, b.resource) })
	wanted := map[uuid.UUID]bool{}
	kept := uses[:0:0]
	for _, u := range uses {
		more := 0
		for _, id := range slices.Compact(slices.SortedFunc(slices.Values(u.secrets), compareIDs)) {
			if !wanted[id] {
				more++
			}
		}
		if len(wanted)+more > bundle.MaxSecrets {
			out.warnings = append(out.warnings, resourceWarning(WarningSecretsTruncated, u.resource))
			u.drop()
			continue
		}
		for _, id := range u.secrets {
			wanted[id] = true
		}
		kept = append(kept, u)
	}
	sum := sha256.Sum256(t.secretsKey)
	keyHash := hex.EncodeToString(sum[:])
	sealed := map[uuid.UUID]bundle.Secret{}
	failed := map[uuid.UUID]string{}
	for _, id := range slices.SortedFunc(maps.Keys(wanted), compareIDs) {
		sec, write, code := c.sealOne(ctx, org, t, id, keyHash, s)
		if code != "" {
			failed[id] = code
			continue
		}
		sealed[id] = sec
		if write != nil {
			out.writes = append(out.writes, *write)
		}
	}
	carried := map[uuid.UUID]bool{}
	for _, u := range kept {
		if code := failure(u.secrets, failed); code != "" {
			out.warnings = append(out.warnings, resourceWarning(code, u.resource))
			u.drop()
			continue
		}
		for _, id := range u.secrets {
			carried[id] = true
		}
	}
	out.keep = []uuid.UUID{}
	for _, id := range slices.SortedFunc(maps.Keys(carried), compareIDs) {
		out.list = append(out.list, sealed[id])
		out.keep = append(out.keep, id)
	}
	out.writes = slices.DeleteFunc(out.writes, func(w pgstore.UpsertDeviceSealedSecretParams) bool { return !carried[w.SecretID] })
	return out
}

// compareIDs orders IDs by their canonical text, the order of Bundle.Secrets.
func compareIDs(a, b uuid.UUID) int { return strings.Compare(a.String(), b.String()) }

// failure is the warning code of the first failed secret of ids, or "" when none failed.
func failure(ids []uuid.UUID, failed map[uuid.UUID]string) string {
	for _, id := range ids {
		if code := failed[id]; code != "" {
			return code
		}
	}
	return ""
}

// sealOne returns the sealed secret id for the device and, on a cache miss, the cache row to write with the bundle; on
// a failure it returns the warning code instead. A failed decryption is remembered for the round, so a Transit outage
// costs one call per secret, not one per device.
func (c *Compiler) sealOne(ctx context.Context, org uuid.UUID, t compileTarget, id uuid.UUID, keyHash string, s *orgSecrets) (
	bundle.Secret, *pgstore.UpsertDeviceSealedSecretParams, string,
) {
	stored, ok := s.stored[id]
	if !ok {
		slog.WarnContext(ctx, "a configuration secret a resource names is not in the compile's snapshot; its resources are left out",
			"device_id", t.id, "secret_id", id)
		return bundle.Secret{}, nil, WarningSecretsUnavailable
	}
	// The additional data binds the canonical lower-case UUID text, which the agent's bundle.OpenSecret uses too.
	secretID, deviceID := id.String(), t.id.String()
	if row, hit := s.sealed[t.id][id]; hit && row.SecretVersion == stored.Version && row.DeviceKeySha256 == keyHash {
		return bundle.Secret{ID: secretID, Version: stored.Version, Enc: base64.StdEncoding.EncodeToString(row.Enc),
			Ciphertext: base64.StdEncoding.EncodeToString(row.Ciphertext)}, nil, ""
	}
	if s.unreadable[id] {
		return bundle.Secret{}, nil, WarningSecretsUnavailable
	}
	plain, ok := s.plain[id]
	if !ok {
		err := errors.New("no Transit client for config-secrets configured")
		if c.cfg.Secrets != nil {
			plain, err = c.cfg.Secrets.DecryptContext(ctx, app.ConfigSecretsKey, org, bao.ConfigSecretField(id), stored.Ciphertext)
		}
		if err != nil {
			slog.WarnContext(ctx, "decrypting a configuration secret failed; its resources are left out until the next compile",
				"secret_id", id, "error", err)
			s.unreadable[id] = true
			return bundle.Secret{}, nil, WarningSecretsUnavailable
		}
		s.plain[id] = plain
	}
	enc, ct, err := secretbox.Seal(t.secretsKey, deviceID, secretID, stored.Version, plain)
	if err != nil {
		slog.WarnContext(ctx, "a configuration secret cannot be sealed to the device's key; its resources are left out",
			"device_id", t.id, "secret_id", id, "error", err)
		return bundle.Secret{}, nil, WarningSecretsKeyInvalid
	}
	write := &pgstore.UpsertDeviceSealedSecretParams{DeviceID: t.id, SecretID: id, OrganizationID: org,
		SecretVersion: stored.Version, DeviceKeySha256: keyHash, Enc: enc, Ciphertext: ct}
	return bundle.Secret{ID: secretID, Version: stored.Version, Enc: base64.StdEncoding.EncodeToString(enc),
		Ciphertext: base64.StdEncoding.EncodeToString(ct)}, write, ""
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
