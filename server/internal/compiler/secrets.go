package compiler

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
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
	// WarningSecretsUnavailable: a secret cannot be read for sealing (Transit refused its decryption with a client error,
	// or the secret is not in the compile's snapshot), so the resources that name it are left out. A Transit failure
	// that may pass on a retry fails the compile round instead, and every device keeps its bundle.
	WarningSecretsUnavailable = "secrets_unavailable" //nolint:gosec // a warning code, not a credential
	// WarningSecretsTruncated: the resources of the device name more secrets than a bundle carries (bundle.MaxSecrets);
	// in resource ID order, a resource whose secrets would exceed the bound is left out.
	WarningSecretsTruncated = "secrets_truncated" //nolint:gosec // a warning code, not a credential
	// WarningSecretsCarried: a resource the device's latest published bundle contains could not get its secrets for the
	// reason in params.reason (secrets_unsupported for a missing key, secrets_key_invalid or secrets_unavailable), so the
	// bundle carries that resource and its sealed secrets as last published while everything else is current (plan M22
	// decisions 87 to 91). The first compile that can seal it publishes the current version. params: resource_id,
	// reason.
	WarningSecretsCarried = "secrets_carried" //nolint:gosec // a warning code, not a credential
)

// carriedKeyChanged is the secrets_carried reason when a carried secret was sealed to a key the device has since
// replaced: the device cannot open the carried value, and the profile needs a successful seal (PDK-1186 security
// review 2). It is still carried, because the agent keeps a profile's existing files when its value does not open
// (plan M22 decision 92), while a dropped profile would be removed.
const carriedKeyChanged = "key_changed"

// secretUse is a rendered resource that names configuration secrets. spec is the resource as rendered, stored as the
// copy a later compile may carry forward (plan M22 decision 89). drop removes it from the bundle when the device cannot
// receive its secrets. carry, when set, puts the copy of the device's latest published bundle in its place instead
// (plan M22 decision 87); it changes nothing when it fails. A network profile carries, because removing it could cut
// the device off (design contract point 8). previous are carrying uses of other resources the device's latest
// published bundle may contain in this one's place (a Wi-Fi profile of the same name that resolution no longer picks,
// plan M22 decision 88): when this use cannot get its secrets and the device has none of its own copy, the first of
// them with a copy is carried instead and this one is dropped.
type secretUse struct {
	resource string
	secrets  []uuid.UUID
	spec     json.RawMessage
	drop     func()
	carry    func(prev json.RawMessage) error
	previous []secretUse
}

// bundleSecretUses returns the resources of b that name a configuration secret: the Wi-Fi and WireGuard profiles of
// the network section (plan M22 decision 22).
func bundleSecretUses(_ uuid.UUID, b *bundle.Bundle, shadowedWiFi map[string][]string) []secretUse {
	return networkSecretUses(b, shadowedWiFi)
}

// orgSecrets are an organization's configuration secrets, the sealed values and the published copies of the compiled
// devices, from the compile's snapshot, plus the values decrypted during the compile round; wipe clears those after
// the round.
type orgSecrets struct {
	stored map[uuid.UUID]pgstore.ListConfigSecretsForCompileRow
	sealed map[uuid.UUID]map[uuid.UUID]pgstore.ListDeviceSealedSecretsRow
	// published are the copies of each device's latest published bundle, by device and resource ID.
	published map[uuid.UUID]map[string]pgstore.ListDevicePublishedSecretUsesRow
	plain     map[uuid.UUID][]byte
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
		published: map[uuid.UUID]map[string]pgstore.ListDevicePublishedSecretUsesRow{}, unreadable: map[uuid.UUID]bool{}}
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
	published, err := q.ListDevicePublishedSecretUses(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("list published secret uses: %w", err)
	}
	for _, r := range published {
		if s.published[r.DeviceID] == nil {
			s.published[r.DeviceID] = map[string]pgstore.ListDevicePublishedSecretUsesRow{}
		}
		s.published[r.DeviceID][r.ResourceID] = r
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
// whose rows the bundle keeps (every other row of the device is deleted with it), the copies of its resources that
// name a secret (every other copy of the device is deleted with it) and the warnings.
type sealedSecrets struct {
	list      []bundle.Secret
	writes    []pgstore.UpsertDeviceSealedSecretParams
	keep      []uuid.UUID
	published []publishedUse
	warnings  []compileWarning
}

// publishedUse is the copy of a bundle's resource that names secrets (plan M22 decision 89).
type publishedUse struct {
	resource string
	spec     json.RawMessage
	secrets  []uuid.UUID
}

// drop leaves u out of the bundle with the warning code.
func (out *sealedSecrets) drop(u secretUse, code string) {
	out.warnings = append(out.warnings, resourceWarning(code, u.resource))
	u.drop()
}

// carriedUse is a use that cannot get its secrets for reason, with the copy of the device's latest published bundle
// that takes its place.
type carriedUse struct {
	use    secretUse
	copied pgstore.ListDevicePublishedSecretUsesRow
	reason string
}

// sealSecrets seals the secrets that uses name to the device's key (plan M22 decisions 21, 23 and 87 to 89).
//   - An agent older than secretsAgent gets none: every use is dropped with secrets_unsupported, never carried, even
//     after an A/B rollback from a newer agent.
//   - A use the device's latest published bundle contains (its copy row) is sealed first. When it cannot get its
//     secrets (secrets_unsupported for a missing key, secrets_key_invalid, secrets_unavailable) and it carries, the
//     copy and the sealed rows it references take its place with secrets_carried; without a copy, without one of
//     those rows or without carry it is dropped with the reason. A use the device never had is dropped with the reason.
//   - bundle.MaxSecrets bounds the union: carried uses first, then fresh uses with a copy row, then the other uses,
//     each in resource ID order; a use whose secrets do not fit is dropped with secrets_truncated and never carried.
//   - A secret is taken from the cache while its version and the device key's SHA-256 match the cached row, else
//     decrypted through Transit and sealed anew. A secret a fresh use and a carried use both name gets the fresh value.
//
// A Transit failure that may pass on a retry returns the error: the round fails, and every device keeps its bundle.
func (c *Compiler) sealSecrets(ctx context.Context, org uuid.UUID, t compileTarget, uses []secretUse, s *orgSecrets) (sealedSecrets, error) {
	var out sealedSecrets
	if len(uses) == 0 {
		return out, nil
	}
	if buildinfo.OlderRelease(t.agent, secretsAgent) {
		for _, u := range uses {
			out.drop(u, WarningSecretsUnsupported)
		}
		return out, nil
	}
	uses = slices.SortedFunc(slices.Values(uses), func(a, b secretUse) int { return strings.Compare(a.resource, b.resource) })
	noKey := len(t.secretsKey) != secretbox.KeySize
	var keyHash string
	if !noKey {
		sum := sha256.Sum256(t.secretsKey)
		keyHash = hex.EncodeToString(sum[:])
	}
	sealed := map[uuid.UUID]bundle.Secret{}
	writes := map[uuid.UUID]pgstore.UpsertDeviceSealedSecretParams{}
	failed := map[uuid.UUID]string{}
	// seal seals the secrets of ids not tried yet and returns the warning code of the first of ids that failed.
	seal := func(ids []uuid.UUID) (string, error) {
		if noKey {
			return WarningSecretsUnsupported, nil
		}
		for _, id := range ids {
			if _, ok := sealed[id]; ok || failed[id] != "" {
				continue
			}
			sec, write, code, err := c.sealOne(ctx, org, t, id, keyHash, s)
			if err != nil {
				return "", err
			}
			if code != "" {
				failed[id] = code
				continue
			}
			sealed[id] = sec
			if write != nil {
				writes[id] = *write
			}
		}
		return failure(ids, failed), nil
	}

	var carried []carriedUse
	var copiedFresh, others []secretUse
	for _, u := range uses {
		copied, had := s.published[t.id][u.resource]
		if !had {
			cu, err := carryPrevious(u, seal, s.published[t.id], s.sealed[t.id])
			if err != nil {
				return sealedSecrets{}, err
			}
			if cu != nil {
				out.drop(u, cu.reason)
				carried = append(carried, *cu)
				continue
			}
			others = append(others, u)
			continue
		}
		code, err := seal(u.secrets)
		if err != nil {
			return sealedSecrets{}, err
		}
		switch {
		case code == "":
			copiedFresh = append(copiedFresh, u)
		case u.carry == nil || slices.ContainsFunc(copied.SecretIds, func(id uuid.UUID) bool { _, ok := s.sealed[t.id][id]; return !ok }):
			out.drop(u, code)
		default:
			carried = append(carried, carriedUse{use: u, copied: copied, reason: code})
		}
	}

	slices.SortFunc(carried, func(a, b carriedUse) int { return strings.Compare(a.use.resource, b.use.resource) })
	wanted := map[uuid.UUID]bool{}
	fits := func(ids []uuid.UUID) bool {
		more := 0
		for _, id := range slices.Compact(slices.SortedFunc(slices.Values(ids), compareIDs)) {
			if !wanted[id] {
				more++
			}
		}
		if len(wanted)+more > bundle.MaxSecrets {
			return false
		}
		for _, id := range ids {
			wanted[id] = true
		}
		return true
	}
	carriedIDs, freshIDs := map[uuid.UUID]bool{}, map[uuid.UUID]bool{}
	for _, cu := range carried {
		if !fits(cu.copied.SecretIds) {
			out.drop(cu.use, WarningSecretsTruncated)
			continue
		}
		if err := cu.use.carry(cu.copied.Spec); err != nil {
			slog.WarnContext(ctx, "a published resource cannot be carried forward; it is left out", "device_id", t.id,
				"resource_id", cu.use.resource, "error", err)
			out.drop(cu.use, cu.reason)
			continue
		}
		reason := cu.reason
		if !noKey && slices.ContainsFunc(cu.copied.SecretIds, func(id uuid.UUID) bool { return s.sealed[t.id][id].DeviceKeySha256 != keyHash }) {
			reason = carriedKeyChanged
		}
		out.warnings = append(out.warnings, compileWarning{code: WarningSecretsCarried,
			params: map[string]any{"resource_id": cu.use.resource, "reason": reason}})
		out.published = append(out.published, publishedUse{resource: cu.use.resource, spec: cu.copied.Spec, secrets: cu.copied.SecretIds})
		for _, id := range cu.copied.SecretIds {
			carriedIDs[id] = true
		}
	}
	fresh := func(u secretUse) {
		out.published = append(out.published, publishedUse{resource: u.resource, spec: u.spec, secrets: u.secrets})
		for _, id := range u.secrets {
			freshIDs[id] = true
		}
	}
	for _, u := range copiedFresh {
		if !fits(u.secrets) {
			out.drop(u, WarningSecretsTruncated)
			continue
		}
		fresh(u)
	}
	for _, u := range others {
		if !fits(u.secrets) {
			out.drop(u, WarningSecretsTruncated)
			continue
		}
		code, err := seal(u.secrets)
		if err != nil {
			return sealedSecrets{}, err
		}
		if code != "" {
			out.drop(u, code)
			continue
		}
		fresh(u)
	}

	out.keep = []uuid.UUID{}
	for _, id := range slices.SortedFunc(maps.Keys(wanted), compareIDs) {
		switch {
		case freshIDs[id]:
			out.list = append(out.list, sealed[id])
			if w, ok := writes[id]; ok {
				out.writes = append(out.writes, w)
			}
		case carriedIDs[id]:
			row := s.sealed[t.id][id]
			out.list = append(out.list, bundle.Secret{ID: id.String(), Version: row.SecretVersion,
				Enc: base64.StdEncoding.EncodeToString(row.Enc), Ciphertext: base64.StdEncoding.EncodeToString(row.Ciphertext)})
		default:
			continue
		}
		out.keep = append(out.keep, id)
	}
	return out, nil
}

// carryPrevious returns the use of u.previous to carry in place of u, which the device never had, when u cannot get
// its secrets (the reason) and the device's latest published bundle contains that previous resource with all the
// sealed rows its copy references (plan M22 decision 88, resolution switch); else nil.
func carryPrevious(u secretUse, seal func([]uuid.UUID) (string, error), published map[string]pgstore.ListDevicePublishedSecretUsesRow,
	sealed map[uuid.UUID]pgstore.ListDeviceSealedSecretsRow,
) (*carriedUse, error) {
	for _, p := range u.previous {
		copied, had := published[p.resource]
		if !had || p.carry == nil || slices.ContainsFunc(copied.SecretIds, func(id uuid.UUID) bool { _, ok := sealed[id]; return !ok }) {
			continue
		}
		code, err := seal(u.secrets)
		if err != nil || code == "" {
			return nil, err
		}
		return &carriedUse{use: p, copied: copied, reason: code}, nil
	}
	return nil, nil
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
// a failure of this secret or device it returns the warning code instead, and on a Transit failure that may pass on a
// retry the error. A refused decryption is remembered for the round, so it costs one call per secret, not one per
// device.
func (c *Compiler) sealOne(ctx context.Context, org uuid.UUID, t compileTarget, id uuid.UUID, keyHash string, s *orgSecrets) (
	bundle.Secret, *pgstore.UpsertDeviceSealedSecretParams, string, error,
) {
	stored, ok := s.stored[id]
	if !ok {
		slog.WarnContext(ctx, "a configuration secret a resource names is not in the compile's snapshot; its resources are left out",
			"device_id", t.id, "secret_id", id)
		return bundle.Secret{}, nil, WarningSecretsUnavailable, nil
	}
	// The additional data binds the canonical lower-case UUID text, which the agent's bundle.OpenSecret uses too.
	secretID, deviceID := id.String(), t.id.String()
	if row, hit := s.sealed[t.id][id]; hit && row.SecretVersion == stored.Version && row.DeviceKeySha256 == keyHash {
		return bundle.Secret{ID: secretID, Version: stored.Version, Enc: base64.StdEncoding.EncodeToString(row.Enc),
			Ciphertext: base64.StdEncoding.EncodeToString(row.Ciphertext)}, nil, "", nil
	}
	if s.unreadable[id] {
		return bundle.Secret{}, nil, WarningSecretsUnavailable, nil
	}
	plain, ok := s.plain[id]
	if !ok {
		if c.cfg.Secrets == nil {
			return bundle.Secret{}, nil, "", errors.New("no Transit client for config-secrets configured")
		}
		var err error
		plain, err = c.cfg.Secrets.DecryptContext(ctx, app.ConfigSecretsKey, org, bao.ConfigSecretField(id), stored.Ciphertext)
		if errors.Is(err, bao.ErrRefused) {
			slog.WarnContext(ctx, "OpenBao refused to decrypt a configuration secret; the resources that name it get no value",
				"secret_id", id, "error", err)
			s.unreadable[id] = true
			return bundle.Secret{}, nil, WarningSecretsUnavailable, nil
		}
		if err != nil {
			return bundle.Secret{}, nil, "", fmt.Errorf("decrypt configuration secret %s: %w", id, err)
		}
		s.plain[id] = plain
	}
	enc, ct, err := secretbox.Seal(t.secretsKey, deviceID, secretID, stored.Version, plain)
	if err != nil {
		slog.WarnContext(ctx, "a configuration secret cannot be sealed to the device's key; its resources are left out",
			"device_id", t.id, "secret_id", id, "error", err)
		return bundle.Secret{}, nil, WarningSecretsKeyInvalid, nil
	}
	write := &pgstore.UpsertDeviceSealedSecretParams{DeviceID: t.id, SecretID: id, OrganizationID: org,
		SecretVersion: stored.Version, DeviceKeySha256: keyHash, Enc: enc, Ciphertext: ct}
	return bundle.Secret{ID: secretID, Version: stored.Version, Enc: base64.StdEncoding.EncodeToString(enc),
		Ciphertext: base64.StdEncoding.EncodeToString(ct)}, write, "", nil
}

func resourceWarning(code, resource string) compileWarning {
	return compileWarning{code: code, params: map[string]any{"resource_id": resource}}
}

// recordSealed writes the cache rows and the copies of a committed bundle and deletes the device's rows of every
// secret and resource it no longer contains, in the bundle's transaction. The rows of the secrets a carried resource
// references are kept as they are (plan M22 decision 89, the exception to decision 21).
func recordSealed(ctx context.Context, q *pgstore.Queries, org uuid.UUID, r rendered) error {
	// The shared locks serialize with a deletion of one of the secrets (LockConfigSecretForDelete): either the
	// deletion sees this bundle's copies and refuses, or this write sees the secret gone and the device is compiled
	// again from a new snapshot, so no copy ever names a deleted secret.
	if len(r.sealed.keep) > 0 {
		if err := q.LockConfigSecretsForPublish(ctx, r.sealed.keep); err != nil {
			return fmt.Errorf("lock secrets: %w", err)
		}
		present, err := q.CountConfigSecretsPresent(ctx, r.sealed.keep)
		if err != nil {
			return fmt.Errorf("count secrets: %w", err)
		}
		if int(present) != len(r.sealed.keep) {
			return fmt.Errorf("a secret of the bundle was deleted concurrently: %w", errSeqConflict)
		}
	}
	for _, w := range r.sealed.writes {
		if err := q.UpsertDeviceSealedSecret(ctx, w); err != nil {
			return fmt.Errorf("store sealed secret: %w", err)
		}
	}
	keep := r.sealed.keep
	if keep == nil {
		keep = []uuid.UUID{}
	}
	if err := q.DeleteDeviceSealedSecretsExcept(ctx, pgstore.DeleteDeviceSealedSecretsExceptParams{DeviceID: r.device, Keep: keep}); err != nil {
		return fmt.Errorf("delete sealed secrets: %w", err)
	}
	resources := []string{}
	for _, u := range r.sealed.published {
		if err := q.UpsertDevicePublishedSecretUse(ctx, pgstore.UpsertDevicePublishedSecretUseParams{OrganizationID: org,
			DeviceID: r.device, ResourceID: u.resource, Spec: u.spec, SecretIds: u.secrets}); err != nil {
			return fmt.Errorf("store published secret use: %w", err)
		}
		resources = append(resources, u.resource)
	}
	if err := q.DeleteDevicePublishedSecretUsesExcept(ctx, pgstore.DeleteDevicePublishedSecretUsesExceptParams{
		DeviceID: r.device, Keep: resources}); err != nil {
		return fmt.Errorf("delete published secret uses: %w", err)
	}
	return nil
}
