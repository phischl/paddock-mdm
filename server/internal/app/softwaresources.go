package app

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/server/internal/adapters/postgres/pgstore"
	"github.com/phischl/paddock-mdm/server/internal/domain/audit"
	"github.com/phischl/paddock-mdm/server/internal/domain/software"
	"github.com/phischl/paddock-mdm/server/internal/domain/statechange"
	"github.com/phischl/paddock-mdm/server/internal/platform/db"
	"github.com/phischl/paddock-mdm/server/internal/principal"
	"github.com/phischl/paddock-mdm/server/internal/problem"
)

// Specs of the software source actions (plan M13a decision 4): a source is a root-equivalent trust anchor, so every
// change needs an organization administrator with a fresh step-up; API tokens never have one.
var (
	SpecSoftwareSourceCreate = ActionSpec{Code: audit.CodeSoftwareSourceCreated, AllowedRoles: RolesAdmin, RequiresStepUp: true}
	SpecSoftwareSourceUpdate = ActionSpec{Code: audit.CodeSoftwareSourceUpdated, AllowedRoles: RolesAdmin, RequiresStepUp: true}
	SpecSoftwareSourceDelete = ActionSpec{Code: audit.CodeSoftwareSourceDeleted, AllowedRoles: RolesAdmin, RequiresStepUp: true}
)

// SoftwareSources are the use cases of the organization's package sources: APT repositories (plan M13a decisions 1–6)
// and Flatpak remotes (plan M13b decision 5). The server never contacts a source. Every write records a change set
// (plan M13c decision 3); a source change is never staged.
type SoftwareSources struct {
	runner *ActionRunner
	org    *db.OrgPool
}

// SoftwareSourceView is a source with the number of catalog entries that use it.
type SoftwareSourceView struct {
	pgstore.SoftwareSource
	EntryCount int64
}

// NewSoftwareSources creates the use cases.
func NewSoftwareSources(runner *ActionRunner, org *db.OrgPool) *SoftwareSources {
	return &SoftwareSources{runner: runner, org: org}
}

// List returns one page of sources; q matches name and slug.
func (s *SoftwareSources) List(ctx context.Context, page ListPage) (Listed[SoftwareSourceView], error) {
	var out Listed[SoftwareSourceView]
	if _, err := RequireOrg(ctx, RolesRead); err != nil {
		return out, err
	}
	err := s.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		n, err := q.CountSoftwareSources(ctx, pgstore.CountSoftwareSourcesParams{QPattern: page.QPattern, CountLimit: countLimit})
		if err != nil {
			return fmt.Errorf("count software sources: %w", err)
		}
		out.Count = int(n)
		rows, err := q.ListSoftwareSources(ctx, pgstore.ListSoftwareSourcesParams{
			QPattern: page.QPattern, Sort: page.Sort, SkipRows: page.Offset, MaxRows: page.Limit,
		})
		if err != nil {
			return fmt.Errorf("list software sources: %w", err)
		}
		out.Items = make([]SoftwareSourceView, len(rows))
		for i, r := range rows {
			out.Items[i] = SoftwareSourceView{SoftwareSource: r.SoftwareSource, EntryCount: r.EntryCount}
		}
		return nil
	})
	return out, err
}

// Get returns one source with its signing key.
func (s *SoftwareSources) Get(ctx context.Context, id uuid.UUID) (SoftwareSourceView, error) {
	var out SoftwareSourceView
	if _, err := RequireOrg(ctx, RolesRead); err != nil {
		return out, err
	}
	err := s.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		row, err := q.GetSoftwareSource(ctx, id)
		if err != nil {
			return notFound(err)
		}
		out = SoftwareSourceView{SoftwareSource: row.SoftwareSource, EntryCount: row.EntryCount}
		return nil
	})
	return out, err
}

// Create adds a source (audited: software_source.created). The typed fingerprint must equal the signing key's; the
// key policy is checked before the comparison, so a refused key answers invalid_request whatever was typed. A source
// without a kind is an APT repository.
func (s *SoftwareSources) Create(ctx context.Context, in software.SourceInput) (SoftwareSourceView, error) {
	var out SoftwareSourceView
	in.Name = software.NormalizeName(in.Name)
	if in.Kind == "" {
		in.Kind = software.SourceKindAPT
	}
	in.URIs, in.Suites, in.Components, in.Architectures = nonNil(in.URIs), nonNil(in.Suites), nonNil(in.Components), nonNil(in.Architectures)
	spec := SpecSoftwareSourceCreate
	spec.Params = map[string]any{
		"kind": software.DisplayParam(in.Kind, maxKindParam),
		"name": software.DisplayParam(in.Name, software.MaxNameLength), "slug": software.DisplayParam(in.Slug, maxSlugParam),
		"uris": displayParams(in.URIs, software.MaxURIs, software.MaxURILength), "suites": displayParams(in.Suites, software.MaxSuites, maxSuiteParam),
		"components":  displayParams(in.Components, software.MaxComponents, maxComponentParam),
		"fingerprint": software.DisplayParam(software.NormalizeFingerprint(in.Fingerprint), maxFingerprintParam),
	}
	err := s.runner.RunTx(ctx, ScopeOrg, spec, withChangeSet(func(ctx context.Context, q *pgstore.Queries, rec Recorder) error {
		key, err := software.ValidateSource(in)
		if err != nil {
			return softwareSourceProblem(err)
		}
		if err := approvalGate(ctx, q, rec); err != nil {
			return err
		}
		rec.SetParam("fingerprint", key.Fingerprint)
		rec.SetParam("weak_key", key.WeakKey)
		org, err := orgOf(ctx)
		if err != nil {
			return err
		}
		p, _ := principal.From(ctx)
		out.SoftwareSource, err = q.InsertSoftwareSource(ctx, pgstore.InsertSoftwareSourceParams{
			ID: uuid.Must(uuid.NewV7()), OrganizationID: org, Kind: in.Kind, Slug: in.Slug, Name: in.Name, Uris: in.URIs,
			Suites: in.Suites, Components: in.Components, Architectures: in.Architectures, SigningKey: key.SigningKey,
			Fingerprint: key.Fingerprint, WeakKey: key.WeakKey, CreatedBy: uuid.NullUUID{UUID: p.ID, Valid: p.ID != uuid.Nil},
		})
		if db.IsUniqueViolation(err, "") {
			return problem.AlreadyExists.WithDetail("a software source with this slug or name exists")
		}
		if err != nil {
			return err
		}
		rec.SetTarget(sourceTarget(out.SoftwareSource))
		rec.StateChanged(statechange.ScopeOrg, org)
		return nil
	}))
	return out, err
}

// SourceUpdate are the changes of a source; nil keeps the stored value. Slug is immutable and refused when given, Kind
// is immutable and refused when it differs from the stored kind; SigningKey and Fingerprint only come together.
type SourceUpdate struct {
	Kind, Slug, Name                        *string
	URIs, Suites, Components, Architectures *[]string
	SigningKey, Fingerprint                 *string
}

// Update changes a source (audited: software_source.updated with the changed fields and the old and the new
// fingerprint). Every rule is checked on the merged state of the stored source and the change, so a change of the
// suites alone cannot leave a source that apt refuses.
func (s *SoftwareSources) Update(ctx context.Context, id uuid.UUID, in SourceUpdate) (SoftwareSourceView, error) {
	var out SoftwareSourceView
	spec := SpecSoftwareSourceUpdate
	spec.Target = &audit.Target{Type: "software_source", ID: id.String()}
	err := s.runner.RunTx(ctx, ScopeOrg, spec, withChangeSet(func(ctx context.Context, q *pgstore.Queries, rec Recorder) error {
		old, err := q.GetSoftwareSourceForUpdate(ctx, id)
		if err != nil {
			return notFound(err)
		}
		rec.SetTarget(sourceTarget(old))
		if old.Kind == software.SourceKindPaddock {
			return errSystemSource
		}
		if err := approvalGate(ctx, q, rec); err != nil {
			return err
		}
		merged, fields := mergeSource(old, in)
		rec.SetParam("name", software.DisplayParam(merged.Name, software.MaxNameLength))
		rec.SetParam("slug", old.Slug)
		rec.SetParam("kind", old.Kind)
		// A submitted key counts as a change until validation shows it is the stored key in other armor, so a refused
		// key change still names signing_key.
		if in.SigningKey != nil && *in.SigningKey != old.SigningKey {
			rec.SetParam("fields", append(slices.Clone(fields), "signing_key"))
		} else {
			rec.SetParam("fields", fields)
		}
		rec.SetParam("fingerprint", software.DisplayParam(software.NormalizeFingerprint(merged.Fingerprint), maxFingerprintParam))
		rec.SetParam("old_fingerprint", old.Fingerprint)
		switch {
		case in.Slug != nil:
			return problem.InvalidRequest.WithDetail("slug cannot be changed")
		case in.Kind != nil && *in.Kind != old.Kind:
			return problem.InvalidRequest.WithDetail("kind cannot be changed")
		case (in.SigningKey == nil) != (in.Fingerprint == nil):
			return problem.InvalidRequest.WithDetail("signing_key and fingerprint must be given together")
		}
		key, err := software.ValidateSource(merged)
		if err != nil {
			return softwareSourceProblem(err)
		}
		if key.SigningKey != old.SigningKey {
			fields = append(fields, "signing_key")
		}
		rec.SetParam("fields", fields)
		rec.SetParam("fingerprint", key.Fingerprint)
		rec.SetParam("weak_key", key.WeakKey)
		out.SoftwareSource, err = q.UpdateSoftwareSource(ctx, pgstore.UpdateSoftwareSourceParams{
			ID: id, Name: merged.Name, Uris: merged.URIs, Suites: merged.Suites, Components: merged.Components,
			Architectures: merged.Architectures, SigningKey: key.SigningKey, Fingerprint: key.Fingerprint,
			WeakKey: key.WeakKey,
		})
		if db.IsUniqueViolation(err, "") {
			return problem.AlreadyExists.WithDetail("a software source with this name exists")
		}
		if err != nil {
			return notFound(err)
		}
		if out.EntryCount, err = q.CountSoftwareCatalogEntriesBySource(ctx, uuid.NullUUID{UUID: id, Valid: true}); err != nil {
			return fmt.Errorf("count the catalog entries of software source %s: %w", id, err)
		}
		rec.SetTarget(sourceTarget(out.SoftwareSource))
		rec.StateChanged(statechange.ScopeOrg, out.OrganizationID)
		return nil
	}))
	return out, err
}

// Delete removes a source (audited: software_source.deleted); the devices remove its source file and keyring.
func (s *SoftwareSources) Delete(ctx context.Context, id uuid.UUID) error {
	spec := SpecSoftwareSourceDelete
	spec.Target = &audit.Target{Type: "software_source", ID: id.String()}
	return s.runner.RunTx(ctx, ScopeOrg, spec, withChangeSet(func(ctx context.Context, q *pgstore.Queries, rec Recorder) error {
		old, err := q.GetSoftwareSourceForUpdate(ctx, id)
		if err != nil {
			return notFound(err)
		}
		rec.SetTarget(sourceTarget(old))
		rec.SetParam("name", old.Name)
		rec.SetParam("slug", old.Slug)
		rec.SetParam("kind", old.Kind)
		rec.SetParam("fingerprint", old.Fingerprint)
		rec.SetParam("weak_key", old.WeakKey)
		if old.Kind == software.SourceKindPaddock {
			return errSystemSource
		}
		// The source is locked, so no entry can start using it between the count and the delete.
		used, err := q.CountSoftwareCatalogEntriesBySource(ctx, uuid.NullUUID{UUID: id, Valid: true})
		if err != nil {
			return err
		}
		if used > 0 {
			return problem.InUse.WithDetail("a catalog entry uses this source")
		}
		n, err := q.DeleteSoftwareSource(ctx, id)
		if err != nil {
			return err
		}
		if n == 0 {
			return problem.NotFound
		}
		rec.StateChanged(statechange.ScopeOrg, old.OrganizationID)
		return nil
	}))
}

// errSystemSource refuses a change of the system source of the Paddock repository, which the worker maintains (plan
// M13c decision 11).
var errSystemSource = problem.InvalidState.WithDetail("the source of the Paddock repository is maintained by Paddock and cannot be changed or deleted")

// mergeSource applies a change to a stored source and returns the result with the names of the fields whose value
// changed, except the signing key, which counts as changed only when its canonical form differs after validation.
// The stored fingerprint stands for the typed one when the key stays.
func mergeSource(old pgstore.SoftwareSource, in SourceUpdate) (software.SourceInput, []string) {
	m := software.SourceInput{
		Kind: old.Kind, Slug: old.Slug, Name: old.Name, URIs: old.Uris, Suites: old.Suites, Components: old.Components,
		Architectures: old.Architectures, SigningKey: old.SigningKey, Fingerprint: old.Fingerprint,
	}
	fields := []string{}
	if in.Name != nil && software.NormalizeName(*in.Name) != old.Name {
		m.Name = software.NormalizeName(*in.Name)
		fields = append(fields, "name")
	}
	for _, f := range []struct {
		name string
		in   *[]string
		dst  *[]string
	}{{"uris", in.URIs, &m.URIs}, {"suites", in.Suites, &m.Suites}, {"components", in.Components, &m.Components}, {"architectures", in.Architectures, &m.Architectures}} {
		if f.in != nil && !slices.Equal(*f.in, *f.dst) {
			*f.dst = nonNil(*f.in)
			fields = append(fields, f.name)
		}
	}
	if in.SigningKey != nil {
		m.SigningKey = *in.SigningKey
		if in.Fingerprint != nil {
			m.Fingerprint = *in.Fingerprint
		}
	}
	return m, fields
}

// Bounds of request text in the audit params beyond the domain's limits: a kind, the slug and suite patterns'
// maximum, a component's, and a typed fingerprint with its group separators.
const (
	maxKindParam        = 16
	maxSlugParam        = 41
	maxSuiteParam       = 64
	maxComponentParam   = 32
	maxFingerprintParam = 64
)

// displayParams bounds a list of request values for the audit params (software.DisplayParam per value); a longer list
// is cut to maxItems and ends in "…".
func displayParams(values []string, maxItems, maxRunes int) []string {
	out := make([]string, 0, min(len(values), maxItems+1))
	for i, v := range values {
		if i == maxItems {
			return append(out, "…")
		}
		out = append(out, software.DisplayParam(v, maxRunes))
	}
	return out
}

// softwareSourceProblem maps a validation error of the domain to its problem; the detail is the rule without the sentinel.
func softwareSourceProblem(err error) error {
	if errors.Is(err, software.ErrFingerprint) {
		return problem.FingerprintMismatch.WithDetail(strings.TrimPrefix(err.Error(), software.ErrFingerprint.Error()+": "))
	}
	if errors.Is(err, software.ErrSource) {
		return problem.InvalidRequest.WithDetail(strings.TrimPrefix(err.Error(), software.ErrSource.Error()+": "))
	}
	return err
}

func sourceTarget(s pgstore.SoftwareSource) audit.Target {
	return audit.Target{Type: "software_source", ID: s.ID.String(), Display: s.Name}
}
