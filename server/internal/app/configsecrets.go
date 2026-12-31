package app

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/server/internal/adapters/postgres/pgstore"
	"github.com/phischl/paddock-mdm/server/internal/domain/audit"
	"github.com/phischl/paddock-mdm/server/internal/domain/statechange"
	"github.com/phischl/paddock-mdm/server/internal/platform/bao"
	"github.com/phischl/paddock-mdm/server/internal/platform/db"
	"github.com/phischl/paddock-mdm/server/internal/principal"
	"github.com/phischl/paddock-mdm/server/internal/problem"
)

// Specs of the configuration secret writes (plan M22 decision 20, ADR 0063 decision 2): an organization administrator
// with a fresh step-up; API tokens never complete one. None of them goes through a change set or the change-request
// registry: their bodies carry a value, which must not be stored (decision 24, plan M21 decision 35a).
var (
	SpecConfigSecretCreate = ActionSpec{Code: audit.CodeConfigSecretCreated, AllowedRoles: RolesAdmin, RequiresStepUp: true}
	SpecConfigSecretRotate = ActionSpec{Code: audit.CodeConfigSecretRotated, AllowedRoles: RolesAdmin, RequiresStepUp: true}
	SpecConfigSecretDelete = ActionSpec{Code: audit.CodeConfigSecretDeleted, AllowedRoles: RolesAdmin, RequiresStepUp: true}
)

// ConfigSecretsKey is the derived Transit key of the configuration secrets (plan M22 decision 19): the api encrypts,
// the compiler alone decrypts.
const ConfigSecretsKey = "config-secrets" //nolint:gosec // a Transit key name, not a credential

// MaxConfigSecretValue bounds a value in bytes (plan M22 decision 20).
const MaxConfigSecretValue = 4096

var configSecretName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// ConfigSecretKeys encrypts a value with a derived Transit key under the context of the organization and field
// (bao.Client). The api has no decrypt capability on config-secrets, so the port offers none.
type ConfigSecretKeys interface {
	Encrypt(ctx context.Context, key string, org uuid.UUID, field bao.ContextField, plaintext []byte) (string, error)
}

// ConfigSecret is a stored configuration secret without its value, which the API never returns.
type ConfigSecret struct {
	ID        uuid.UUID
	Name      string
	Version   int64
	CreatedAt time.Time
	UpdatedAt time.Time
}

// ConfigSecrets are the use cases of the configuration secrets (plan M22 §3.4).
type ConfigSecrets struct {
	runner *ActionRunner
	org    *db.OrgPool
	keys   ConfigSecretKeys
}

// NewConfigSecrets creates the use cases.
func NewConfigSecrets(runner *ActionRunner, org *db.OrgPool, keys ConfigSecretKeys) *ConfigSecrets {
	return &ConfigSecrets{runner: runner, org: org, keys: keys}
}

// List returns one page of the organization's secrets, matched by name (org_admin).
func (c *ConfigSecrets) List(ctx context.Context, page ListPage) (Listed[ConfigSecret], error) {
	var out Listed[ConfigSecret]
	if _, err := RequireOrg(ctx, RolesAdmin); err != nil {
		return out, err
	}
	err := c.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		n, err := q.CountConfigSecrets(ctx, pgstore.CountConfigSecretsParams{QPattern: page.QPattern, CountLimit: countLimit})
		if err != nil {
			return fmt.Errorf("count config secrets: %w", err)
		}
		out.Count = int(n)
		rows, err := q.ListConfigSecrets(ctx, pgstore.ListConfigSecretsParams{QPattern: page.QPattern, Sort: page.Sort,
			SkipRows: page.Offset, MaxRows: page.Limit})
		if err != nil {
			return fmt.Errorf("list config secrets: %w", err)
		}
		for _, r := range rows {
			out.Items = append(out.Items, ConfigSecret(r))
		}
		return nil
	})
	return out, err
}

// Get returns a secret without its value (org_admin); a missing one and another organization's are not_found.
func (c *ConfigSecrets) Get(ctx context.Context, id uuid.UUID) (ConfigSecret, error) {
	var out ConfigSecret
	if _, err := RequireOrg(ctx, RolesAdmin); err != nil {
		return out, err
	}
	err := c.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		row, err := q.GetConfigSecret(ctx, id)
		if err != nil {
			return notFound(err)
		}
		out = ConfigSecret(row)
		return nil
	})
	return out, err
}

// Create stores a new secret at version 1 as Transit ciphertext (audited: config_secret.created with name and
// version). A name outside ^[a-z0-9][a-z0-9-]{0,62}$ or a value outside 1–4096 bytes is invalid_request; a name the
// organization already uses is name_taken. Nothing references a new secret, so nothing is recompiled.
func (c *ConfigSecrets) Create(ctx context.Context, name string, value []byte) (ConfigSecret, error) {
	var out ConfigSecret
	id := uuid.New()
	spec := SpecConfigSecretCreate
	// The name is recorded only once it is valid: a value pasted into the name field by mistake must never reach the
	// immutable audit trail through the failure event.
	spec.Target = &audit.Target{Type: "config_secret", ID: id.String()}
	err := c.runner.RunTx(ctx, ScopeOrg, spec, func(ctx context.Context, q *pgstore.Queries, rec Recorder) error {
		if err := validateConfigSecret(name, value); err != nil {
			return err
		}
		rec.SetTarget(audit.Target{Type: "config_secret", ID: id.String(), Display: name})
		rec.SetParam("name", name)
		org, err := orgOf(ctx)
		if err != nil {
			return err
		}
		ct, err := c.keys.Encrypt(ctx, ConfigSecretsKey, org, bao.ConfigSecretField(id), value)
		if err != nil {
			return fmt.Errorf("encrypt config secret: %w", err)
		}
		p, _ := principal.From(ctx)
		row, err := q.InsertConfigSecret(ctx, pgstore.InsertConfigSecretParams{ID: id, OrganizationID: org, Name: name,
			Ciphertext: ct, CreatedBy: uuid.NullUUID{UUID: p.ID, Valid: p.ID != uuid.Nil}})
		if db.IsUniqueViolation(err, "config_secret_organization_id_name_key") {
			return problem.NameTaken.WithDetail("a configuration secret with this name exists")
		}
		if err != nil {
			return err
		}
		out = ConfigSecret(row)
		rec.SetParam("version", out.Version)
		return nil
	})
	return out, err
}

// Rotate replaces the value of a secret and raises its version by one (audited: config_secret.rotated with name and
// version), and recompiles the organization's devices: each one that carries the secret gets it sealed anew.
func (c *ConfigSecrets) Rotate(ctx context.Context, id uuid.UUID, value []byte) (ConfigSecret, error) {
	var out ConfigSecret
	spec := SpecConfigSecretRotate
	spec.Target = &audit.Target{Type: "config_secret", ID: id.String()}
	err := c.runner.RunTx(ctx, ScopeOrg, spec, func(ctx context.Context, q *pgstore.Queries, rec Recorder) error {
		cur, err := q.GetConfigSecretForUpdate(ctx, id)
		if err != nil {
			return notFound(err)
		}
		rec.SetTarget(audit.Target{Type: "config_secret", ID: id.String(), Display: cur.Name})
		rec.SetParam("name", cur.Name)
		if err := validateConfigSecret(cur.Name, value); err != nil {
			return err
		}
		org, err := orgOf(ctx)
		if err != nil {
			return err
		}
		ct, err := c.keys.Encrypt(ctx, ConfigSecretsKey, org, bao.ConfigSecretField(id), value)
		if err != nil {
			return fmt.Errorf("encrypt config secret: %w", err)
		}
		row, err := q.ReplaceConfigSecretValue(ctx, pgstore.ReplaceConfigSecretValueParams{ID: id, Ciphertext: ct})
		if err != nil {
			return err
		}
		out = ConfigSecret(row)
		rec.SetParam("version", out.Version)
		rec.StateChanged(statechange.ScopeOrg, org)
		return nil
	})
	return out, err
}

// Delete removes a secret and the values sealed from it (audited: config_secret.deleted with name and version) and
// recompiles the organization's devices, so a device that holds its bundle for the secret is compiled again. A secret
// a configuration still references (a network profile, PDK-1187) is in_use: their foreign keys refuse the deletion. So
// is one a device's published bundle still names (plan M22 decision 89a): deleting it would drop a network profile the
// device carries forward and could cut it off; the problem detail counts the devices and says how to find and free them.
func (c *ConfigSecrets) Delete(ctx context.Context, id uuid.UUID) error {
	spec := SpecConfigSecretDelete
	spec.Target = &audit.Target{Type: "config_secret", ID: id.String()}
	return c.runner.RunTx(ctx, ScopeOrg, spec, func(ctx context.Context, q *pgstore.Queries, rec Recorder) error {
		cur, err := q.GetConfigSecretForUpdate(ctx, id)
		if err != nil {
			return notFound(err)
		}
		rec.SetTarget(audit.Target{Type: "config_secret", ID: id.String(), Display: cur.Name})
		rec.SetParam("name", cur.Name)
		rec.SetParam("version", cur.Version)
		// Waits for a compile that is committing a bundle with the secret (LockConfigSecretsForPublish), so the check
		// below sees that bundle's copies (PDK-1186 review 4).
		if err := q.LockConfigSecretForDelete(ctx, id); err != nil {
			return fmt.Errorf("lock config secret: %w", err)
		}
		if err := secretPublished(ctx, q, cur.Name, id); err != nil {
			return err
		}
		_, err = q.DeleteConfigSecret(ctx, id)
		if db.IsForeignKeyViolation(err) {
			return problem.InUse.WithDetail("a configuration references the secret; remove the reference first")
		}
		if err != nil {
			return err
		}
		org, err := orgOf(ctx)
		if err != nil {
			return err
		}
		rec.StateChanged(statechange.ScopeOrg, org)
		return nil
	})
}

// maxNamedPublishers bounds the devices a refused deletion names in its problem detail.
const maxNamedPublishers = 5

// secretPublished returns the 409 in_use of deleting a secret that published bundles still name, nil when none does.
func secretPublished(ctx context.Context, q *pgstore.Queries, name string, id uuid.UUID) error {
	count, err := q.CountDevicesPublishingSecret(ctx, id)
	if err != nil {
		return fmt.Errorf("count devices publishing secret %s: %w", id, err)
	}
	if count == 0 {
		return nil
	}
	rows, err := q.ListDevicesPublishingSecret(ctx, pgstore.ListDevicesPublishingSecretParams{SecretID: id, MaxRows: maxNamedPublishers})
	if err != nil {
		return fmt.Errorf("list devices publishing secret %s: %w", id, err)
	}
	named := make([]string, 0, len(rows))
	for _, r := range rows {
		named = append(named, r.Hostname)
	}
	list := strings.Join(named, ", ")
	if more := int(count) - len(named); more > 0 {
		list += fmt.Sprintf(" and %d more", more)
	}
	return problem.InUse.WithDetail(fmt.Sprintf("configuration secret %q is still in the published configuration of %d "+
		"devices (%s); list them with GET /api/v1/devices?config_secret_id=%s. A device carries the secret while its bundle still "+
		"names it, either as the current value or because a network profile stays in its earlier version while the "+
		"current one cannot be sealed for it (compile warning secrets_carried): fix those devices (their encryption "+
		"key or agent), or remove the profile or take the devices out of its audience. Once they were compiled without "+
		"the secret it can be deleted; replacing its value stays possible meanwhile. Retired devices do not count",
		name, count, list, id))
}

// validateConfigSecret never names the value in its detail.
func validateConfigSecret(name string, value []byte) error {
	if !configSecretName.MatchString(name) {
		return problem.InvalidRequest.WithDetail("name: lower-case letters, digits and hyphens, 1 to 63 characters, starting with a letter or digit")
	}
	if len(value) == 0 || len(value) > MaxConfigSecretValue {
		return problem.InvalidRequest.WithDetail(fmt.Sprintf("value: 1 to %d bytes", MaxConfigSecretValue))
	}
	return nil
}
