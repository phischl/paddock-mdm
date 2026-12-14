package app_test

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/phischl/paddock-mdm/server/internal/adapters/postgres/pgstore"
	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/auditwriter"
	"github.com/phischl/paddock-mdm/server/internal/domain/audit"
	"github.com/phischl/paddock-mdm/server/internal/platform/db"
	"github.com/phischl/paddock-mdm/server/internal/principal"
	"github.com/phischl/paddock-mdm/server/internal/problem"
	"github.com/phischl/paddock-mdm/server/internal/testsupport/pgtest"
)

var commitTrigger sync.Once

type harness struct {
	runner  *app.ActionRunner
	super   *pgx.Conn
	org     uuid.UUID
	orgPool *db.OrgPool
}

func newHarness(t *testing.T) harness {
	t.Helper()
	return newHarnessWith(t)
}

// newHarnessWith is newHarness with runner options.
func newHarnessWith(t *testing.T, opts ...app.RunnerOption) harness {
	t.Helper()
	env := pgtest.SharedPaddock(t)
	commitTrigger.Do(func() {
		// Injected commit failure: a deferred constraint trigger raises at COMMIT for a magic group name.
		conn, err := pgx.Connect(context.Background(), env.Super)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close(context.Background()) }()
		_, err = conn.Exec(context.Background(), `
			CREATE FUNCTION fail_on_commit() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN
			  IF NEW.name = 'fail-on-commit' THEN RAISE EXCEPTION 'injected commit failure'; END IF;
			  RETURN NULL;
			END $$;
			CREATE CONSTRAINT TRIGGER fail_on_commit AFTER INSERT ON device_group
			  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION fail_on_commit();`)
		if err != nil {
			t.Fatal(err)
		}
	})
	ctx := context.Background()
	orgPool, err := db.NewOrgPool(ctx, env.API, db.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(orgPool.Close)
	platformPool, err := db.NewPlatformPool(ctx, env.Platform, db.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(platformPool.Close)
	super, err := pgx.Connect(ctx, env.Super)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = super.Close(ctx) })

	h := harness{
		runner:  app.NewActionRunner(orgPool, platformPool, func(context.Context) string { return "corr-" + t.Name() }, opts...),
		super:   super,
		org:     uuid.Must(uuid.NewV7()),
		orgPool: orgPool,
	}
	_, err = super.Exec(ctx, "INSERT INTO organization (id, slug, name, status) VALUES ($1, $2, 'Test', 'active')",
		h.org, "t"+h.org.String()[24:])
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func (h harness) admin(role principal.Role) context.Context {
	return principal.With(context.Background(), principal.Principal{
		Kind: principal.KindAdmin, ID: uuid.Must(uuid.NewV7()), Display: "alice", Role: role, OrganizationID: h.org, IP: "192.0.2.1",
	})
}

type actionRow struct {
	org       uuid.UUID
	code      string
	status    string
	outcome   *string
	errorCode *string
}

// recorded returns the action rows and outbox payloads written for one correlation ID.
func (h harness) recorded(t *testing.T, correlation string) ([]actionRow, []audit.Event) {
	t.Helper()
	ctx := context.Background()
	rows, err := h.super.Query(ctx, "SELECT organization_id, code, status, outcome, error_code FROM action WHERE correlation_id = $1", correlation)
	if err != nil {
		t.Fatal(err)
	}
	actions, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (actionRow, error) {
		var a actionRow
		err := r.Scan(&a.org, &a.code, &a.status, &a.outcome, &a.errorCode)
		return a, err
	})
	if err != nil {
		t.Fatal(err)
	}
	rows, err = h.super.Query(ctx, "SELECT payload FROM outbox WHERE payload->>'correlation_id' = $1 ORDER BY id", correlation)
	if err != nil {
		t.Fatal(err)
	}
	events, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (audit.Event, error) {
		var raw []byte
		var ev audit.Event
		if err := r.Scan(&raw); err != nil {
			return ev, err
		}
		return ev, json.Unmarshal(raw, &ev)
	})
	if err != nil {
		t.Fatal(err)
	}
	return actions, events
}

func expectOne(t *testing.T, h harness, outcome audit.Outcome, errorCode string) audit.Event {
	t.Helper()
	actions, events := h.recorded(t, "corr-"+t.Name())
	if len(actions) != 1 || len(events) != 1 {
		t.Fatalf("want exactly one action and one outbox event, got %d actions, %d events", len(actions), len(events))
	}
	a, ev := actions[0], events[0]
	if a.status != "finished" || a.outcome == nil || *a.outcome != string(outcome) {
		t.Fatalf("action = %+v, want finished/%s", a, outcome)
	}
	if ev.Outcome != outcome || ev.ErrorCode != errorCode || ev.Schema != audit.Schema {
		t.Fatalf("event outcome %s/%q, want %s/%q", ev.Outcome, ev.ErrorCode, outcome, errorCode)
	}
	if !ev.RecordedAt.IsZero() {
		t.Fatal("outbox payload must not carry recorded_at")
	}
	return ev
}

func createGroup(name string) func(ctx context.Context, q *pgstore.Queries, rec app.Recorder) error {
	return func(ctx context.Context, q *pgstore.Queries, rec app.Recorder) error {
		p, _ := principal.From(ctx)
		g, err := q.InsertDeviceGroup(ctx, pgstore.InsertDeviceGroupParams{ID: uuid.Must(uuid.NewV7()), OrganizationID: p.OrganizationID, Name: name})
		if err != nil {
			return err
		}
		rec.SetTarget(audit.Target{Type: "device_group", ID: g.ID.String(), Display: g.Name})
		return nil
	}
}

var createSpec = app.ActionSpec{
	Code:         audit.CodeDeviceGroupCreated,
	AllowedRoles: []principal.Role{principal.RoleOrgAdmin, principal.RoleOrgOperator},
	Params:       map[string]any{"name": "g"},
}

func TestRunTxSuccess(t *testing.T) {
	h := newHarness(t)
	if err := h.runner.RunTx(h.admin(principal.RoleOrgAdmin), app.ScopeOrg, createSpec, createGroup("ok")); err != nil {
		t.Fatal(err)
	}
	ev := expectOne(t, h, audit.OutcomeSuccess, "")
	if ev.OrganizationID != h.org || ev.Code != audit.CodeDeviceGroupCreated || ev.Target == nil || ev.Target.Display != "ok" ||
		ev.Actor.Type != audit.ActorAdmin || ev.Actor.IP != "192.0.2.1" || ev.Source != audit.SourcePortal {
		t.Fatalf("unexpected event %+v", ev)
	}
}

func TestRunTxFnError(t *testing.T) {
	h := newHarness(t)
	err := h.runner.RunTx(h.admin(principal.RoleOrgAdmin), app.ScopeOrg, createSpec,
		func(ctx context.Context, q *pgstore.Queries, rec app.Recorder) error {
			if err := createGroup("rolled-back")(ctx, q, rec); err != nil {
				return err
			}
			return problem.NameTaken
		})
	if !errors.Is(err, problem.NameTaken) {
		t.Fatalf("RunTx = %v, want name_taken", err)
	}
	expectOne(t, h, audit.OutcomeFailure, "name_taken")
	var n int
	if err := h.super.QueryRow(context.Background(), "SELECT count(*) FROM device_group WHERE name = 'rolled-back'").Scan(&n); err != nil || n != 0 {
		t.Fatalf("the use case's change was not rolled back (%d rows, %v)", n, err)
	}
}

func TestRunTxCommitError(t *testing.T) {
	h := newHarness(t)
	err := h.runner.RunTx(h.admin(principal.RoleOrgAdmin), app.ScopeOrg, createSpec, createGroup("fail-on-commit"))
	if err == nil {
		t.Fatal("RunTx succeeded despite the injected commit failure")
	}
	expectOne(t, h, audit.OutcomeFailure, "internal")
}

func TestRunTxDenied(t *testing.T) {
	h := newHarness(t)
	called := false
	err := h.runner.RunTx(h.admin(principal.RoleOrgAuditor), app.ScopeOrg, createSpec,
		func(context.Context, *pgstore.Queries, app.Recorder) error { called = true; return nil })
	if !errors.Is(err, app.ErrForbidden) {
		t.Fatalf("RunTx = %v, want forbidden", err)
	}
	if called {
		t.Fatal("fn ran for a denied principal")
	}
	expectOne(t, h, audit.OutcomeDenied, "forbidden")
}

// TestRunTxIf (plan M20 decision 24): fn reporting true records like RunTx, false records nothing, an error records a
// failure, and a denied principal records a denial without running fn.
func TestRunTxIf(t *testing.T) {
	t.Run("applied", func(t *testing.T) {
		h := newHarness(t)
		applied, err := h.runner.RunTxIf(h.admin(principal.RoleOrgAdmin), app.ScopeOrg, createSpec,
			func(ctx context.Context, q *pgstore.Queries, rec app.Recorder) (bool, error) {
				return true, createGroup("if-applied")(ctx, q, rec)
			})
		if err != nil || !applied {
			t.Fatalf("RunTxIf = %v, %v; want applied", applied, err)
		}
		expectOne(t, h, audit.OutcomeSuccess, "")
	})
	t.Run("superseded", func(t *testing.T) {
		h := newHarness(t)
		applied, err := h.runner.RunTxIf(h.admin(principal.RoleOrgAdmin), app.ScopeOrg, createSpec,
			func(context.Context, *pgstore.Queries, app.Recorder) (bool, error) { return false, nil })
		if err != nil || applied {
			t.Fatalf("RunTxIf = %v, %v; want not applied", applied, err)
		}
		if actions, events := h.recorded(t, "corr-"+t.Name()); len(actions) != 0 || len(events) != 0 {
			t.Fatalf("a superseded action recorded %d actions, %d events", len(actions), len(events))
		}
	})
	t.Run("error", func(t *testing.T) {
		h := newHarness(t)
		applied, err := h.runner.RunTxIf(h.admin(principal.RoleOrgAdmin), app.ScopeOrg, createSpec,
			func(context.Context, *pgstore.Queries, app.Recorder) (bool, error) { return true, problem.NameTaken })
		if !errors.Is(err, problem.NameTaken) || applied {
			t.Fatalf("RunTxIf = %v, %v; want name_taken", applied, err)
		}
		expectOne(t, h, audit.OutcomeFailure, "name_taken")
	})
	t.Run("denied", func(t *testing.T) {
		h := newHarness(t)
		called := false
		applied, err := h.runner.RunTxIf(h.admin(principal.RoleOrgAuditor), app.ScopeOrg, createSpec,
			func(context.Context, *pgstore.Queries, app.Recorder) (bool, error) { called = true; return true, nil })
		if !errors.Is(err, app.ErrForbidden) || applied || called {
			t.Fatalf("RunTxIf = %v, %v, fn ran %v; want forbidden without fn", applied, err, called)
		}
		expectOne(t, h, audit.OutcomeDenied, "forbidden")
	})
}

// TestRunTxStepUp (plan M4a decision 7): an action that requires a step-up is denied with step_up_required without a
// step-up or with one older than 300 s; a fresh step-up runs it and marks the actor. RequireStepUp inside the action
// behaves alike.
func TestRunTxStepUp(t *testing.T) {
	spec := createSpec
	spec.RequiresStepUp = true
	withStepUp := func(h harness, at time.Time) context.Context {
		p, _ := principal.From(h.admin(principal.RoleOrgAdmin))
		p.StepUpAt = at
		return principal.With(context.Background(), p)
	}
	for name, at := range map[string]time.Time{"none": {}, "301 s old": time.Now().Add(-301 * time.Second)} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			called := false
			err := h.runner.RunTx(withStepUp(h, at), app.ScopeOrg, spec,
				func(context.Context, *pgstore.Queries, app.Recorder) error { called = true; return nil })
			if !errors.Is(err, problem.StepUpRequired) || called {
				t.Fatalf("RunTx = %v (fn called: %v), want step_up_required", err, called)
			}
			if ev := expectOne(t, h, audit.OutcomeDenied, "step_up_required"); ev.Actor.StepUp {
				t.Fatal("denied event marks the actor as stepped up")
			}
		})
	}
	t.Run("fresh", func(t *testing.T) {
		h := newHarness(t)
		if err := h.runner.RunTx(withStepUp(h, time.Now().Add(-299*time.Second)), app.ScopeOrg, spec, createGroup("stepped-up")); err != nil {
			t.Fatal(err)
		}
		if ev := expectOne(t, h, audit.OutcomeSuccess, ""); !ev.Actor.StepUp {
			t.Fatal("the actor is not marked as stepped up")
		}
	})
	t.Run("shortened window", func(t *testing.T) {
		h := newHarnessWith(t, app.WithStepUpWindow(30*time.Second))
		if h.runner.StepUpWindow() != 30*time.Second {
			t.Fatalf("window %s", h.runner.StepUpWindow())
		}
		err := h.runner.RunTx(withStepUp(h, time.Now().Add(-31*time.Second)), app.ScopeOrg, spec, createGroup("too-old"))
		if !errors.Is(err, problem.StepUpRequired) {
			t.Fatalf("31 s old with a 30 s window: %v", err)
		}
		expectOne(t, h, audit.OutcomeDenied, "step_up_required")
		h = newHarnessWith(t, app.WithStepUpWindow(30*time.Second))
		if err := h.runner.RunTx(withStepUp(h, time.Now().Add(-29*time.Second)), app.ScopeOrg, spec, createGroup("in-window")); err != nil {
			t.Fatalf("29 s old with a 30 s window: %v", err)
		}
	})
	t.Run("API token", func(t *testing.T) {
		h := newHarness(t)
		p, _ := principal.From(h.admin(principal.RoleOrgAdmin))
		p.APITokenID, p.APITokenName, p.StepUpAt = uuid.Must(uuid.NewV7()), "ci", time.Now()
		err := h.runner.RunTx(principal.With(context.Background(), p), app.ScopeOrg, spec, createGroup("token"))
		if !errors.Is(err, problem.StepUpRequired) ||
			problem.From(err).Detail != "this change needs an interactive administrator: API tokens cannot complete a step-up" {
			t.Fatalf("RunTx = %v, want the API token detail", err)
		}
		expectOne(t, h, audit.OutcomeDenied, "step_up_required")
	})
	t.Run("MCP session", func(t *testing.T) {
		h := newHarness(t)
		p, _ := principal.From(h.admin(principal.RoleOrgAdmin))
		p.Channel, p.MCPClient, p.MCPWriteEnabled, p.StepUpAt = principal.ChannelMCP, "claude-code/2.1", true, time.Now()
		err := h.runner.RunTx(principal.With(context.Background(), p), app.ScopeOrg, spec, createGroup("mcp"))
		if !errors.Is(err, problem.StepUpRequired) ||
			problem.From(err).Detail != "this change needs an interactive administrator in the portal: MCP sessions cannot complete a step-up" {
			t.Fatalf("RunTx = %v, want the MCP detail", err)
		}
		if ev := expectOne(t, h, audit.OutcomeDenied, "step_up_required"); ev.Source != audit.SourceMCP || ev.Actor.StepUp {
			t.Fatalf("denied MCP event %+v", ev)
		}
	})
	t.Run("required inside the action", func(t *testing.T) {
		h := newHarness(t)
		err := h.runner.RunTx(withStepUp(h, time.Time{}), app.ScopeOrg, createSpec,
			func(ctx context.Context, q *pgstore.Queries, rec app.Recorder) error {
				if err := createGroup("needs-step-up")(ctx, q, rec); err != nil {
					return err
				}
				return rec.RequireStepUp()
			})
		if !errors.Is(err, problem.StepUpRequired) {
			t.Fatalf("RunTx = %v, want step_up_required", err)
		}
		expectOne(t, h, audit.OutcomeDenied, "step_up_required")
	})
}

// TestRunTxSourceAndClient: the event source follows the principal's channel and the MCP client's name is the actor's
// client; the actor type stays the human's (plan M14 §3.2 item 8).
func TestRunTxSourceAndClient(t *testing.T) {
	platformSpec := app.ActionSpec{Code: audit.CodeOrganizationCreated}
	noop := func(context.Context, *pgstore.Queries, app.Recorder) error { return nil }
	for _, tc := range []struct {
		name      string
		principal func(h harness) principal.Principal
		scope     app.Scope
		actor     string
		source    string
		client    string
	}{
		{"MCP organization administrator", func(h harness) principal.Principal {
			p, _ := principal.From(h.admin(principal.RoleOrgAdmin))
			p.Channel, p.MCPClient = principal.ChannelMCP, "claude-code/2.1"
			return p
		}, app.ScopeOrg, audit.ActorAdmin, audit.SourceMCP, "claude-code/2.1"},
		{"MCP platform administrator", func(harness) principal.Principal {
			return principal.Principal{Kind: principal.KindPlatformAdmin, ID: uuid.Must(uuid.NewV7()), Role: principal.RolePlatform,
				Channel: principal.ChannelMCP, MCPClient: "claude-desktop/1.0"}
		}, app.ScopePlatform, audit.ActorPlatformAdmin, audit.SourceMCP, "claude-desktop/1.0"},
		{"portal", func(h harness) principal.Principal {
			p, _ := principal.From(h.admin(principal.RoleOrgAdmin))
			p.MCPClient = "ignored without the MCP channel"
			return p
		}, app.ScopeOrg, audit.ActorAdmin, audit.SourcePortal, ""},
		{"API token", func(h harness) principal.Principal {
			p, _ := principal.From(h.admin(principal.RoleOrgAdmin))
			p.APITokenID, p.APITokenName = uuid.Must(uuid.NewV7()), "ci"
			return p
		}, app.ScopeOrg, audit.ActorAPIToken, audit.SourceAPI, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			spec, fn := createSpec, createGroup("g-"+uuid.NewString()[:8])
			if tc.scope == app.ScopePlatform {
				spec, fn = platformSpec, noop
			}
			if err := h.runner.RunTx(principal.With(context.Background(), tc.principal(h)), tc.scope, spec, fn); err != nil {
				t.Fatal(err)
			}
			ev := expectOne(t, h, audit.OutcomeSuccess, "")
			if ev.Source != tc.source || ev.Actor.Type != tc.actor || ev.Actor.Client != tc.client {
				t.Fatalf("event source %q actor %+v, want %q/%q/%q", ev.Source, ev.Actor, tc.source, tc.actor, tc.client)
			}
			var stored string
			if err := h.super.QueryRow(context.Background(), "SELECT source FROM action WHERE id = $1", ev.EventID).Scan(&stored); err != nil ||
				stored != tc.source {
				t.Fatalf("action.source %q (%v), want %q", stored, err, tc.source)
			}
		})
	}
}

func TestRunTxNoOrganizationIsRecordedInPlatform(t *testing.T) {
	h := newHarness(t)
	ctx := principal.With(context.Background(), principal.Principal{Kind: principal.KindPlatformAdmin, ID: uuid.Must(uuid.NewV7()), Role: principal.RolePlatform})
	err := h.runner.RunTx(ctx, app.ScopeOrg, createSpec, createGroup("x"))
	if !errors.Is(err, problem.NoOrganization) {
		t.Fatalf("RunTx = %v, want no_organization", err)
	}
	ev := expectOne(t, h, audit.OutcomeDenied, "no_organization")
	if ev.OrganizationID != audit.PlatformOrganizationID {
		t.Fatalf("denial recorded in %s, want the platform pseudo-organization", ev.OrganizationID)
	}
}

func TestRunTxUnauthenticatedIsNotAudited(t *testing.T) {
	h := newHarness(t)
	err := h.runner.RunTx(context.Background(), app.ScopeOrg, createSpec, createGroup("x"))
	if !errors.Is(err, problem.Unauthenticated) {
		t.Fatalf("RunTx = %v, want unauthenticated", err)
	}
	actions, events := h.recorded(t, "corr-"+t.Name())
	if len(actions)+len(events) != 0 {
		t.Fatal("an unauthenticated request was audited")
	}
}

func platformCtx() context.Context {
	return principal.With(context.Background(), principal.Principal{
		Kind: principal.KindPlatformAdmin, ID: uuid.Must(uuid.NewV7()), Display: "root", Role: principal.RolePlatform,
	})
}

func TestRunExternalFailure(t *testing.T) {
	h := newHarness(t)
	orgID := uuid.Must(uuid.NewV7())
	slug := "ext" + orgID.String()[24:]
	spec := app.ActionSpec{Code: audit.CodeOrganizationCreated, AllowedRoles: []principal.Role{principal.RolePlatform},
		Params: map[string]any{"slug": slug}}
	err := h.runner.RunExternal(platformCtx(), app.ScopePlatform, spec,
		func(ctx context.Context, q *pgstore.Queries, rec app.Recorder) error {
			rec.SetOrganization(orgID)
			_, err := q.InsertOrganization(ctx, pgstore.InsertOrganizationParams{ID: orgID, Slug: slug, Name: slug, Status: "provisioning"})
			return err
		},
		func(context.Context) error { return problem.UpstreamUnavailable },
		func(ctx context.Context, q *pgstore.Queries, rec app.Recorder, externalErr error) error {
			status := "active"
			if externalErr != nil {
				status = "provisioning_failed"
			}
			_, err := q.UpdateOrganizationStatus(ctx, pgstore.UpdateOrganizationStatusParams{ID: orgID, Name: slug, Status: status})
			return err
		})
	if !errors.Is(err, problem.UpstreamUnavailable) {
		t.Fatalf("RunExternal = %v, want upstream_unavailable", err)
	}
	ev := expectOne(t, h, audit.OutcomeFailure, "upstream_unavailable")
	if ev.OrganizationID != orgID || ev.Source != audit.SourcePlatform {
		t.Fatalf("event organization %s source %s, want %s/platform", ev.OrganizationID, ev.Source, orgID)
	}
	var status string
	if err := h.super.QueryRow(context.Background(), "SELECT status FROM organization WHERE id = $1", orgID).Scan(&status); err != nil || status != "provisioning_failed" {
		t.Fatalf("organization status %q (%v), want provisioning_failed", status, err)
	}
}

func TestRunExternalSuccess(t *testing.T) {
	h := newHarness(t)
	orgID := uuid.Must(uuid.NewV7())
	spec := app.ActionSpec{Code: audit.CodeOrganizationCreated, AllowedRoles: []principal.Role{principal.RolePlatform}}
	external := false
	err := h.runner.RunExternal(platformCtx(), app.ScopePlatform, spec,
		func(_ context.Context, _ *pgstore.Queries, rec app.Recorder) error {
			rec.SetOrganization(orgID)
			return nil
		},
		func(context.Context) error { external = true; return nil },
		func(context.Context, *pgstore.Queries, app.Recorder, error) error {
			// The finishing transaction outlasts the millisecond the event's occurred_at is truncated to, so a finish
			// time taken at the transaction's start would land before occurred_at.
			time.Sleep(5 * time.Millisecond)
			return nil
		})
	if err != nil || !external {
		t.Fatalf("RunExternal = %v, external called %v", err, external)
	}
	ev := expectOne(t, h, audit.OutcomeSuccess, "")
	// Migration 00084: the database sets finished_at, never before the event's occurred_at, so the retention round
	// (by finished_at) keeps the row at least as long as the audit index (by occurred_at) shows the event.
	var started, finished time.Time
	if err := h.super.QueryRow(context.Background(), "SELECT started_at, finished_at FROM action WHERE id = $1", ev.EventID).
		Scan(&started, &finished); err != nil {
		t.Fatal(err)
	}
	if finished.Before(ev.OccurredAt) || finished.Before(started) || finished.Sub(ev.OccurredAt) > time.Minute {
		t.Fatalf("finished_at %s, want at or just after occurred_at %s and after started_at %s", finished, ev.OccurredAt, started)
	}
}

// TestRunExternalStoresTheSource: the started row of an external action already carries the source of the principal,
// so the reaper can finalize a stuck MCP action with source mcp (plan M14 amendment 2026-10-28).
func TestRunExternalStoresTheSource(t *testing.T) {
	h := newHarness(t)
	p := principal.Principal{Kind: principal.KindPlatformAdmin, ID: uuid.Must(uuid.NewV7()), Role: principal.RolePlatform,
		Channel: principal.ChannelMCP, MCPClient: "claude-code/2.1"}
	spec := app.ActionSpec{Code: audit.CodeOrganizationCreated, AllowedRoles: []principal.Role{principal.RolePlatform}}
	var status, source string
	err := h.runner.RunExternal(principal.With(context.Background(), p), app.ScopePlatform, spec,
		func(context.Context, *pgstore.Queries, app.Recorder) error { return nil },
		func(ctx context.Context) error {
			return h.super.QueryRow(ctx, "SELECT status, source FROM action WHERE correlation_id = $1", "corr-"+t.Name()).
				Scan(&status, &source)
		},
		func(context.Context, *pgstore.Queries, app.Recorder, error) error { return nil })
	if err != nil || status != "started" || source != audit.SourceMCP {
		t.Fatalf("RunExternal = %v; started row status %q source %q, want started/mcp", err, status, source)
	}
	if ev := expectOne(t, h, audit.OutcomeSuccess, ""); ev.Source != audit.SourceMCP {
		t.Fatalf("event source %q", ev.Source)
	}
}

func TestRunExternalPrepareError(t *testing.T) {
	h := newHarness(t)
	spec := app.ActionSpec{Code: audit.CodeOrganizationCreated}
	external := false
	err := h.runner.RunExternal(platformCtx(), app.ScopePlatform, spec,
		func(context.Context, *pgstore.Queries, app.Recorder) error { return problem.SlugTaken },
		func(context.Context) error { external = true; return nil },
		func(context.Context, *pgstore.Queries, app.Recorder, error) error { return nil })
	if !errors.Is(err, problem.SlugTaken) || external {
		t.Fatalf("RunExternal = %v (external called %v), want slug_taken without external call", err, external)
	}
	expectOne(t, h, audit.OutcomeFailure, "slug_taken")
}

func TestRunExternalDenied(t *testing.T) {
	h := newHarness(t)
	spec := app.ActionSpec{Code: audit.CodeOrganizationCreated, AllowedRoles: []principal.Role{principal.RolePlatform}}
	err := h.runner.RunExternal(h.admin(principal.RoleOrgAdmin), app.ScopePlatform, spec,
		func(context.Context, *pgstore.Queries, app.Recorder) error { t.Fatal("prepare ran"); return nil },
		func(context.Context) error { t.Fatal("external ran"); return nil },
		func(context.Context, *pgstore.Queries, app.Recorder, error) error { return nil })
	if !errors.Is(err, app.ErrForbidden) {
		t.Fatalf("RunExternal = %v, want forbidden", err)
	}
	if ev := expectOne(t, h, audit.OutcomeDenied, "forbidden"); ev.OrganizationID != h.org {
		t.Fatalf("denied platform action recorded in %s, want the caller's organization %s", ev.OrganizationID, h.org)
	}
}

// TestRecordAllOnce: the events are recorded in the claim's transaction only when the claim applies, and with the
// platform scope for a system principal without an organization.
func TestRecordAllOnce(t *testing.T) {
	h := newHarness(t)
	ctx := principal.With(context.Background(), principal.Principal{Kind: principal.KindSystem, Display: "notifier", OrganizationID: h.org})
	spec := func(code audit.Code) app.ActionSpec {
		return app.ActionSpec{Code: code, CorrelationID: "corr-" + t.Name(), Params: map[string]any{"destination": "d"}}
	}
	specs := []app.ActionSpec{spec(audit.CodeNotificationDelivered), spec(audit.CodeNotificationDestinationResumed)}
	stale := func(context.Context, *pgstore.Queries) (bool, error) { return false, nil }
	if ok, err := h.runner.RecordAllOnce(ctx, app.ScopeOrg, specs, stale); ok || err != nil {
		t.Fatalf("stale claim: %t %v", ok, err)
	}
	if actions, _ := h.recorded(t, "corr-"+t.Name()); len(actions) != 0 {
		t.Fatalf("a stale claim recorded %d actions", len(actions))
	}
	fresh := func(context.Context, *pgstore.Queries) (bool, error) { return true, nil }
	if ok, err := h.runner.RecordAllOnce(ctx, app.ScopeOrg, specs, fresh); !ok || err != nil {
		t.Fatalf("fresh claim: %t %v", ok, err)
	}
	actions, events := h.recorded(t, "corr-"+t.Name())
	if len(actions) != 2 || len(events) != 2 || actions[0].org != h.org || actions[1].org != h.org ||
		events[1].Outcome != audit.OutcomeSuccess {
		t.Fatalf("actions %+v events %d", actions, len(events))
	}
	failing := func(context.Context, *pgstore.Queries) (bool, error) { return true, errors.New("boom") }
	if ok, err := h.runner.RecordAllOnce(ctx, app.ScopeOrg, specs, failing); ok || err == nil {
		t.Fatalf("failing claim: %t %v", ok, err)
	}
	if actions, _ := h.recorded(t, "corr-"+t.Name()); len(actions) != 2 {
		t.Fatalf("a failing claim recorded events (%d actions)", len(actions))
	}
	platform := principal.With(context.Background(), principal.Principal{Kind: principal.KindSystem, Display: "notifier"})
	if ok, err := h.runner.RecordAllOnce(platform, app.ScopePlatform, specs[:1], fresh); !ok || err != nil {
		t.Fatalf("platform: %t %v", ok, err)
	}
	actions, _ = h.recorded(t, "corr-"+t.Name())
	platformActions := 0
	for _, a := range actions {
		if a.org == audit.PlatformOrganizationID {
			platformActions++
		}
	}
	if len(actions) != 3 || platformActions != 1 {
		t.Fatalf("platform action %+v", actions)
	}
	if _, err := h.runner.RecordAllOnce(h.admin(principal.RoleOrgAdmin), app.ScopeOrg, specs, fresh); !errors.Is(err, problem.Unauthenticated) {
		t.Fatalf("an administrator recorded system events: %v", err)
	}
	if _, err := h.runner.RecordAllOnce(platform, app.ScopeOrg, specs, fresh); !errors.Is(err, problem.NoOrganization) {
		t.Fatalf("an organization scope without organization: %v", err)
	}
	if actions, _ := h.recorded(t, "corr-"+t.Name()); len(actions) != 3 {
		t.Fatalf("a refused call recorded events (%d actions)", len(actions))
	}

	// Outside a request (decisions-alpha9 item 69): the events without an ID of their own share one generated ID, a
	// spec's own ID is kept, and every event passes the audit writer.
	env := pgtest.SharedPaddock(t)
	orgPool, err := db.NewOrgPool(context.Background(), env.API, db.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(orgPool.Close)
	noRequest := app.NewActionRunner(orgPool, nil, func(context.Context) string { return "" })
	marker := "no-request-" + uuid.NewString()
	ownID := "own-" + marker
	outside := []app.ActionSpec{
		{Code: audit.CodeNotificationDelivered, Params: map[string]any{"destination": marker}},
		{Code: audit.CodeNotificationDestinationResumed, Params: map[string]any{"destination": marker}},
		{Code: audit.CodeNotificationDelivered, Params: map[string]any{"destination": marker}, CorrelationID: ownID},
	}
	if ok, err := noRequest.RecordAllOnce(ctx, app.ScopeOrg, outside, fresh); !ok || err != nil {
		t.Fatalf("outside a request: %t %v", ok, err)
	}
	rows, err := h.super.Query(context.Background(), "SELECT payload FROM outbox WHERE payload -> 'params' ->> 'destination' = $1", marker)
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]int{}
	for rows.Next() {
		var payload []byte
		var ev audit.Event
		if err := rows.Scan(&payload); err != nil || json.Unmarshal(payload, &ev) != nil {
			t.Fatalf("outbox payload %s: %v", payload, err)
		}
		if err := auditwriter.Validate(ev); err != nil {
			t.Errorf("the audit writer refuses %s: %v", ev.Code, err)
		}
		ids[ev.CorrelationID]++
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	shared := 0
	for id, n := range ids {
		if id != ownID && id != "" {
			shared = n
		}
	}
	if len(ids) != 2 || ids[ownID] != 1 || shared != 2 {
		t.Fatalf("correlation IDs outside a request %v, want one generated ID twice and %s once", ids, ownID)
	}
}
