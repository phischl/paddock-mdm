package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/server/internal/adapters/postgres/pgstore"
	"github.com/phischl/paddock-mdm/server/internal/domain/audit"
	"github.com/phischl/paddock-mdm/server/internal/domain/user"
	"github.com/phischl/paddock-mdm/server/internal/domain/usergroup"
	"github.com/phischl/paddock-mdm/server/internal/platform/db"
	"github.com/phischl/paddock-mdm/server/internal/ports"
	"github.com/phischl/paddock-mdm/server/internal/principal"
	"github.com/phischl/paddock-mdm/server/internal/problem"
)

// UserOffboardings are the use cases of the user offboarding (plan M20 decisions 23–28, ADR 0059 decision 1): a plan
// of what is attached to a user, and a recorded workflow that runs the chosen steps, each through its existing audited
// use case under one correlation ID. It never locks, retires or uninstalls a device, issues no device command other
// than rotate_admin_password through LocalAdmin.Rotate, and never changes portal role groups.
type UserOffboardings struct {
	runner *ActionRunner
	org    *db.OrgPool
	dir    ports.UserDirectory
	steps  UserOffboardingSteps
	now    func() time.Time
}

// UserOffboardingSteps are the existing use cases the steps call.
type UserOffboardingSteps struct {
	Users      *Users
	UserGroups *UserGroups
	Logins     *Logins
	Privileges *Privileges
	Devices    *Devices
	LocalAdmin *LocalAdmin
	APITokens  *APITokens
}

// NewUserOffboardings creates the use cases; dir confirms the identity of the administrator accounts whose API tokens
// revoke_api_tokens revokes.
func NewUserOffboardings(runner *ActionRunner, org *db.OrgPool, dir ports.UserDirectory, steps UserOffboardingSteps) *UserOffboardings {
	return &UserOffboardings{runner: runner, org: org, dir: dir, steps: steps, now: time.Now}
}

// Specs of the offboarding's own events.
var (
	SpecUserOffboard         = ActionSpec{Code: audit.CodeUserOffboardingStarted, AllowedRoles: RolesAdmin}
	SpecUserOffboardingRetry = ActionSpec{Code: audit.CodeUserOffboardingRetried, AllowedRoles: RolesAdmin}
	specUserOffboardingDone  = ActionSpec{Code: audit.CodeUserOffboardingCompleted, AllowedRoles: RolesAdmin}
)

// OffboardingRotationLimit is the most devices rotate_local_admin rotates (plan M20 decision 25); more are skipped
// with their count.
const OffboardingRotationLimit = 500

// offboardingSeenWindow is how far back rotate_local_admin and the plan look at the devices the user signed in on.
const offboardingSeenWindow = SeenWindow

// OffboardingInterruptedAfter is how long a run may stay running before the worker's retention round closes it as
// interrupted (plan M20 decision 28a): its steps run in one request, which never takes that long.
const OffboardingInterruptedAfter = 60 * time.Minute

// offboardingRunDeadline ends a run well before the worker may close it as interrupted.
const offboardingRunDeadline = OffboardingInterruptedAfter - 5*time.Minute

// offboardingItems bounds the devices one step reads at once; device ownership and login assignments per user stay
// far below it.
const offboardingItems = 10000

// OffboardingPlan is what is attached to a user (plan M20 §6.4).
type OffboardingPlan struct {
	User                    pgstore.AppUser
	OwnedDevices            []pgstore.ListOwnedDevicesOfUserRow
	OwnedDevicesCount       int
	SeenDevicesCount        int
	LoginAssignmentsCount   int
	ProfileAssignmentsCount int
	Groups                  []pgstore.UserGroup
	PortalRoles             []string
	APITokensCount          int
	Steps                   []OffboardingPlanStep
}

// OffboardingPlanStep is one step of the plan: unavailable steps carry the reason (a user.Detail* code).
type OffboardingPlanStep struct {
	Step      string
	Available bool
	Reason    string
}

// UserOffboarding is an offboarding record with its decoded step results.
type UserOffboarding struct {
	pgstore.UserOffboarding
	Results []user.StepResult
}

// OffboardRequest is the body of POST /users/{id}/offboard.
type OffboardRequest struct {
	Steps           []string
	Reason          string
	ConfirmUsername string
}

// OffboardingQuery selects one page of offboardings.
type OffboardingQuery struct {
	Page   ListPage
	States []string
}

// Plan returns what is attached to a user and the steps (org_admin; a read, not audited).
func (o *UserOffboardings) Plan(ctx context.Context, id uuid.UUID) (OffboardingPlan, error) {
	var out OffboardingPlan
	if _, err := RequireOrg(ctx, RolesAdmin); err != nil {
		return out, err
	}
	since := o.now().Add(-offboardingSeenWindow)
	err := o.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		var err error
		if out.User, err = q.GetAppUser(ctx, id); err != nil {
			return notFound(err)
		}
		if out.OwnedDevices, err = q.ListOwnedDevicesOfUser(ctx, pgstore.ListOwnedDevicesOfUserParams{UserID: id, MaxRows: OffboardingRotationLimit}); err != nil {
			return err
		}
		owned, err := q.CountOwnedDevicesOfUser(ctx, id)
		if err != nil {
			return err
		}
		seen, err := q.CountDevicesSeenWithUser(ctx, pgstore.CountDevicesSeenWithUserParams{Username: out.User.Username, Since: since})
		if err != nil {
			return err
		}
		logins, err := q.ListLoginAssignmentDevicesOfUser(ctx, id)
		if err != nil {
			return err
		}
		profiles, err := q.ListProfileAssignmentsOfUser(ctx, uuid.NullUUID{UUID: id, Valid: true})
		if err != nil {
			return err
		}
		if out.Groups, err = q.ListGroupsOfUser(ctx, id); err != nil {
			return err
		}
		out.PortalRoles = []string{}
		if out.User.AuthentikPk != "" {
			if out.PortalRoles, err = q.ListRolesOfIdentity(ctx, out.User.AuthentikPk); err != nil {
				return err
			}
		}
		tokens, err := candidateTokens(ctx, q, out.User.Username)
		if err != nil {
			return err
		}
		out.OwnedDevicesCount, out.SeenDevicesCount = int(owned), int(seen)
		out.LoginAssignmentsCount, out.ProfileAssignmentsCount, out.APITokensCount = len(logins), len(profiles), len(tokens)
		return nil
	})
	if err != nil {
		return OffboardingPlan{}, err
	}
	out.Steps = planSteps(out)
	return out, nil
}

// candidateTokens are the live API tokens of the administrator accounts named like the user. The plan shows them
// without asking the identity provider; revoke_api_tokens confirms each account's identity first.
func candidateTokens(ctx context.Context, q *pgstore.Queries, username string) ([]uuid.UUID, error) {
	accounts, err := q.ListAdminAccountsByUsername(ctx, username)
	if err != nil || len(accounts) == 0 {
		return nil, err
	}
	ids := make([]uuid.UUID, len(accounts))
	for i, a := range accounts {
		ids[i] = a.ID
	}
	return q.ListLiveApiTokensOfCreators(ctx, ids)
}

func planSteps(p OffboardingPlan) []OffboardingPlanStep {
	local, upstream := 0, 0
	for _, g := range p.Groups {
		if g.Source == usergroup.SourceSynced {
			upstream++
		} else {
			local++
		}
	}
	attached := map[string]bool{
		user.StepLockUser:                 !p.User.Locked || p.User.LockIncomplete,
		user.StepRemoveGroupMemberships:   local > 0,
		user.StepRemoveLoginAssignments:   p.LoginAssignmentsCount > 0,
		user.StepRemoveProfileAssignments: p.ProfileAssignmentsCount > 0,
		user.StepRemoveDeviceOwnership:    p.OwnedDevicesCount > 0,
		user.StepRotateLocalAdmin:         p.OwnedDevicesCount > 0 || p.SeenDevicesCount > 0,
		user.StepRevokeAPITokens:          p.APITokensCount > 0,
		user.StepDeleteUser:               p.User.Source != user.SourceSynced,
	}
	var out []OffboardingPlanStep
	for _, s := range user.OffboardingSteps() {
		step := OffboardingPlanStep{Step: s, Available: attached[s]}
		switch {
		case step.Available:
		case s == user.StepLockUser:
			step.Reason = user.DetailAlreadyLocked
		case s == user.StepDeleteUser || (s == user.StepRemoveGroupMemberships && upstream > 0):
			step.Reason = user.DetailOwnedUpstream
		default:
			step.Reason = user.DetailNothingAttached
		}
		out = append(out, step)
	}
	return out
}

// Offboard records user.offboarding_started with a new record and runs the chosen steps in their fixed order (plan M20
// decision 24); a failed step does not stop the following ones. It returns the finished record.
func (o *UserOffboardings) Offboard(ctx context.Context, id uuid.UUID, in OffboardRequest) (UserOffboarding, error) {
	correlation := o.correlation(ctx)
	spec := SpecUserOffboard
	spec.Target = &audit.Target{Type: "user", ID: id.String()}
	spec.CorrelationID = correlation
	var rec UserOffboarding
	err := o.runner.RunTx(ctx, ScopeOrg, spec, func(ctx context.Context, q *pgstore.Queries, r Recorder) error {
		u, err := q.LockAppUser(ctx, id)
		if err != nil {
			return notFound(err)
		}
		r.SetTarget(audit.Target{Type: "user", ID: id.String(), Display: u.Username})
		r.SetParam("username", u.Username)
		steps, err := user.NormalizeOffboardingSteps(in.Steps)
		if err != nil {
			return problem.InvalidRequestUnprocessed.WithDetail(err.Error())
		}
		r.SetParam("steps", steps)
		reason, err := user.ValidateOffboardingReason(in.Reason)
		if err != nil {
			return problem.InvalidRequestUnprocessed.WithDetail(err.Error())
		}
		r.SetParam("reason", reason)
		if err := user.ConfirmOffboarding(in.ConfirmUsername, u.Username); err != nil {
			return problem.InvalidRequestUnprocessed.WithDetail(err.Error())
		}
		raw, err := json.Marshal(user.PendingResults(steps))
		if err != nil {
			return err
		}
		p, _ := principal.From(ctx)
		row, err := q.InsertUserOffboarding(ctx, pgstore.InsertUserOffboardingParams{
			ID: uuid.Must(uuid.NewV7()), OrganizationID: u.OrganizationID, UserID: id, Username: u.Username, Reason: reason,
			Steps: raw, RequestedBy: p.ID, RequestedByName: p.Display, CorrelationID: correlation,
		})
		if db.IsUniqueViolation(err, "user_offboarding_running_idx") {
			return problem.InvalidState.WithDetail("an offboarding of this user is running")
		}
		if err != nil {
			return err
		}
		r.SetParam("offboarding_id", row.ID.String())
		rec, err = decodeOffboarding(row)
		return err
	})
	if err != nil {
		return UserOffboarding{}, err
	}
	return o.run(ctx, rec, correlation)
}

// correlation is the correlation ID of an offboarding or retry: the request's, or a new one outside a request.
func (o *UserOffboardings) correlation(ctx context.Context) string {
	if c := o.runner.requestCorrelation(ctx); c != "" {
		return c
	}
	return newCorrelationID()
}

// Retry runs the failed steps of a finished offboarding again (plan M20 decision 27, audited: user.offboarding_retried,
// then user.offboarding_completed). The retry is a request of its own: its events, those of its steps included, share
// the retry's correlation ID, while the record keeps the one of the offboarding.
func (o *UserOffboardings) Retry(ctx context.Context, id uuid.UUID) (UserOffboarding, error) {
	correlation := o.correlation(ctx)
	spec := SpecUserOffboardingRetry
	spec.Target = &audit.Target{Type: "user_offboarding", ID: id.String()}
	spec.CorrelationID = correlation
	var rec UserOffboarding
	err := o.runner.RunTx(ctx, ScopeOrg, spec, func(ctx context.Context, q *pgstore.Queries, r Recorder) error {
		cur, err := q.LockUserOffboarding(ctx, id)
		if err != nil {
			return notFound(err)
		}
		r.SetTarget(audit.Target{Type: "user_offboarding", ID: id.String(), Display: cur.Username})
		r.SetParam("offboarding_id", id.String())
		r.SetParam("username", cur.Username)
		if cur.State == user.OffboardingRunning {
			return problem.InvalidState.WithDetail("the offboarding is running")
		}
		if rec, err = decodeOffboarding(cur); err != nil {
			return err
		}
		failed := user.FailedSteps(rec.Results)
		if len(failed) == 0 {
			return problem.InvalidState.WithDetail("the offboarding has no failed step")
		}
		r.SetParam("steps", failed)
		for i := range rec.Results {
			if rec.Results[i].Status == user.StepFailed {
				rec.Results[i].Status, rec.Results[i].Detail = user.StepPending, ""
			}
		}
		raw, err := json.Marshal(rec.Results)
		if err != nil {
			return err
		}
		row, err := q.RestartUserOffboarding(ctx, pgstore.RestartUserOffboardingParams{ID: id, Steps: raw})
		if db.IsUniqueViolation(err, "user_offboarding_running_idx") {
			return problem.InvalidState.WithDetail("an offboarding of this user is running")
		}
		if err != nil {
			return err
		}
		rec.UserOffboarding = row
		return nil
	})
	if err != nil {
		return UserOffboarding{}, err
	}
	return o.run(ctx, rec, correlation)
}

// Get returns one offboarding (org_admin, org_auditor); missing and foreign records are both not_found.
func (o *UserOffboardings) Get(ctx context.Context, id uuid.UUID) (UserOffboarding, error) {
	if _, err := RequireOrg(ctx, RolesAudit); err != nil {
		return UserOffboarding{}, err
	}
	var out UserOffboarding
	err := o.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		row, err := q.GetUserOffboarding(ctx, id)
		if err != nil {
			return notFound(err)
		}
		out, err = decodeOffboarding(row)
		return err
	})
	return out, err
}

// List returns one page of offboardings (org_admin, org_auditor).
func (o *UserOffboardings) List(ctx context.Context, query OffboardingQuery) (Listed[UserOffboarding], error) {
	var out Listed[UserOffboarding]
	if _, err := RequireOrg(ctx, RolesAudit); err != nil {
		return out, err
	}
	err := o.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		n, err := q.CountUserOffboardings(ctx, pgstore.CountUserOffboardingsParams{
			QPattern: query.Page.QPattern, States: query.States, CountLimit: countLimit,
		})
		if err != nil {
			return fmt.Errorf("count offboardings: %w", err)
		}
		rows, err := q.ListUserOffboardings(ctx, pgstore.ListUserOffboardingsParams{
			QPattern: query.Page.QPattern, States: query.States, Sort: query.Page.Sort, SkipRows: query.Page.Offset,
			MaxRows: query.Page.Limit,
		})
		if err != nil {
			return fmt.Errorf("list offboardings: %w", err)
		}
		out.Count, out.Items = int(n), make([]UserOffboarding, len(rows))
		for i, row := range rows {
			if out.Items[i], err = decodeOffboarding(row); err != nil {
				return err
			}
		}
		return nil
	})
	return out, err
}

func decodeOffboarding(row pgstore.UserOffboarding) (UserOffboarding, error) {
	out := UserOffboarding{UserOffboarding: row}
	if err := json.Unmarshal(row.Steps, &out.Results); err != nil {
		return out, fmt.Errorf("offboarding %s steps: %w", row.ID, err)
	}
	return out, nil
}

// run executes the pending steps of rec in order under correlation, stores each outcome as it is known and finishes
// the record with user.offboarding_completed. It does not end with the request. It stops without further steps or
// events once the run is no longer the record's current one (the worker closed it, plan M20 decision 28a) and returns
// the record as it is then.
func (o *UserOffboardings) run(ctx context.Context, rec UserOffboarding, correlation string) (UserOffboarding, error) {
	// The deadline keeps a stalled run from still acting after the worker treats it as interrupted and a retry starts.
	ctx, cancel := context.WithTimeout(withCorrelation(context.WithoutCancel(ctx), correlation), offboardingRunDeadline)
	defer cancel()
	fixed, err := o.fixRotationTargets(ctx, &rec)
	if err != nil {
		return rec, err
	}
	if fixed {
		current, err := o.saveSteps(ctx, rec)
		if err != nil {
			return rec, err
		}
		if !current {
			return o.Get(ctx, rec.ID)
		}
	}
	for i := range rec.Results {
		r := &rec.Results[i]
		if r.Status != user.StepPending {
			continue
		}
		*r = o.step(ctx, rec, *r)
		current, err := o.saveSteps(ctx, rec)
		if err != nil {
			return rec, err
		}
		if !current {
			return o.Get(ctx, rec.ID)
		}
	}
	return o.finish(ctx, rec, correlation)
}

// fixRotationTargets reads the devices rotate_local_admin reaches into its result before any step runs, once per
// offboarding: the devices the user owns are no longer known after remove_device_ownership, also not to a retry after
// an interrupted run (plan M20 decision 25). It reports whether it changed rec.
func (o *UserOffboardings) fixRotationTargets(ctx context.Context, rec *UserOffboarding) (bool, error) {
	for i := range rec.Results {
		r := &rec.Results[i]
		if r.Step != user.StepRotateLocalAdmin || r.Status != user.StepPending || r.Targeted {
			continue
		}
		since := o.now().Add(-offboardingSeenWindow)
		var devices []uuid.UUID
		var skipped int
		err := o.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
			var err error
			devices, err = q.ListRotationDevicesOfUser(ctx, pgstore.ListRotationDevicesOfUserParams{
				UserID: rec.UserID, Username: rec.Username, Since: since, MaxRows: OffboardingRotationLimit + 1,
			})
			if err != nil || len(devices) <= OffboardingRotationLimit {
				return err
			}
			total, err := q.CountRotationDevicesOfUser(ctx, pgstore.CountRotationDevicesOfUserParams{
				UserID: rec.UserID, Username: rec.Username, Since: since,
			})
			devices, skipped = devices[:OffboardingRotationLimit], int(total)-OffboardingRotationLimit
			return err
		})
		if err != nil {
			return false, err
		}
		r.Retry, r.Skipped, r.Targeted = devices, skipped, true
		return true, nil
	}
	return false, nil
}

// saveSteps writes the steps of the run in a transaction of their own; false means the run is no longer current.
func (o *UserOffboardings) saveSteps(ctx context.Context, rec UserOffboarding) (bool, error) {
	raw, err := json.Marshal(rec.Results)
	if err != nil {
		return false, err
	}
	var n int64
	err = o.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		n, err = q.SetUserOffboardingSteps(ctx, pgstore.SetUserOffboardingStepsParams{
			ID: rec.ID, Steps: raw, RunStartedAt: rec.RunStartedAt,
		})
		return err
	})
	return n == 1, err
}

func (o *UserOffboardings) finish(ctx context.Context, rec UserOffboarding, correlation string) (UserOffboarding, error) {
	spec := specUserOffboardingDone
	spec.Target = &audit.Target{Type: "user_offboarding", ID: rec.ID.String(), Display: rec.Username}
	spec.CorrelationID = correlation
	state := user.OffboardingState(rec.Results)
	spec.Params = map[string]any{"offboarding_id": rec.ID.String(), "username": rec.Username, "state": state,
		"results": user.ResultsByStep(rec.Results)}
	raw, err := json.Marshal(rec.Results)
	if err != nil {
		return rec, err
	}
	finished, err := o.runner.RunTxIf(ctx, ScopeOrg, spec, func(ctx context.Context, q *pgstore.Queries, _ Recorder) (bool, error) {
		rows, err := q.FinishUserOffboarding(ctx, pgstore.FinishUserOffboardingParams{
			ID: rec.ID, State: state, Steps: raw, RunStartedAt: rec.RunStartedAt,
		})
		if err != nil || len(rows) == 0 {
			return false, err
		}
		rec.UserOffboarding = rows[0]
		return true, nil
	})
	if err != nil || finished {
		return rec, err
	}
	return o.Get(ctx, rec.ID)
}

// step runs one step and returns its outcome; the use cases it calls record their own events.
func (o *UserOffboardings) step(ctx context.Context, rec UserOffboarding, prev user.StepResult) user.StepResult {
	step := prev.Step
	var r user.StepResult
	var err error
	switch step {
	case user.StepLockUser:
		r, err = o.lockUser(ctx, rec.UserID)
	case user.StepRemoveGroupMemberships:
		r, err = o.removeGroupMemberships(ctx, rec.UserID)
	case user.StepRemoveLoginAssignments:
		r, err = o.removeLoginAssignments(ctx, rec.UserID)
	case user.StepRemoveProfileAssignments:
		r, err = o.removeProfileAssignments(ctx, rec.UserID)
	case user.StepRemoveDeviceOwnership:
		r, err = o.removeDeviceOwnership(ctx, rec.UserID)
	case user.StepRotateLocalAdmin:
		r = o.rotateLocalAdmin(ctx, prev)
	case user.StepRevokeAPITokens:
		r, err = o.revokeAPITokens(ctx, rec.UserID)
	case user.StepDeleteUser:
		r, err = o.deleteUser(ctx, rec)
	}
	r.Step = step
	if err != nil {
		r.Status, r.Detail = user.StepFailed, problemCode(err)
	}
	return r
}

// problemCode is the problem code of a failed use case, the detail of its failed step.
func problemCode(err error) string {
	_, code := OutcomeOf(err)
	return code
}

// tally collects the outcomes of a step that calls a use case per item.
type tally struct {
	done, failed int
	firstFailure string
}

func (t *tally) add(err error) {
	if err == nil {
		t.done++
		return
	}
	if t.failed == 0 {
		t.firstFailure = problemCode(err)
	}
	t.failed++
}

// result is the step's outcome: failed with the first failure's code when an item failed, done when something
// changed, skipped with skipDetail otherwise.
func (t *tally) result(skipDetail string) user.StepResult {
	switch {
	case t.failed > 0:
		return user.StepResult{Status: user.StepFailed, Detail: t.firstFailure, Count: t.done}
	case t.done > 0:
		return user.StepResult{Status: user.StepDone, Count: t.done}
	default:
		return user.StepResult{Status: user.StepSkipped, Detail: skipDetail}
	}
}

func (o *UserOffboardings) lockUser(ctx context.Context, id uuid.UUID) (user.StepResult, error) {
	var u pgstore.AppUser
	if err := o.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		var err error
		u, err = q.GetAppUser(ctx, id)
		return notFound(err)
	}); err != nil {
		return user.StepResult{}, err
	}
	if u.Locked && !u.LockIncomplete {
		return user.StepResult{Status: user.StepSkipped, Detail: user.DetailAlreadyLocked}, nil
	}
	if _, err := o.steps.Users.Lock(ctx, id); err != nil {
		return user.StepResult{}, err
	}
	return user.StepResult{Status: user.StepDone, Count: 1}, nil
}

// removeGroupMemberships leaves every local user group; memberships owned upstream stay (owned_upstream).
func (o *UserOffboardings) removeGroupMemberships(ctx context.Context, id uuid.UUID) (user.StepResult, error) {
	var groups []pgstore.UserGroup
	if err := o.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		var err error
		groups, err = q.ListGroupsOfUser(ctx, id)
		return err
	}); err != nil {
		return user.StepResult{}, err
	}
	var t tally
	upstream := 0
	for _, g := range groups {
		if g.Source == usergroup.SourceSynced {
			upstream++
			continue
		}
		t.add(o.steps.UserGroups.RemoveMember(ctx, g.ID, id))
	}
	if upstream == 0 {
		return t.result(user.DetailNothingAttached), nil
	}
	r := t.result(user.DetailOwnedUpstream)
	if r.Status == user.StepDone {
		r.Detail = user.DetailOwnedUpstream
	}
	return r, nil
}

// removeLoginAssignments removes the user from the direct login assignment of every device through
// Logins.SetAssignment, which also syncs the device's login group in the identity provider.
func (o *UserOffboardings) removeLoginAssignments(ctx context.Context, id uuid.UUID) (user.StepResult, error) {
	var devices []uuid.UUID
	if err := o.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		var err error
		devices, err = q.ListLoginAssignmentDevicesOfUser(ctx, id)
		return err
	}); err != nil {
		return user.StepResult{}, err
	}
	var t tally
	for _, dev := range devices {
		var users, groups []uuid.UUID
		err := o.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
			rows, err := q.ListDeviceLoginAssignments(ctx, dev)
			for _, a := range rows {
				switch {
				case a.SubjectType == SubjectGroup:
					groups = append(groups, a.SubjectID)
				case a.SubjectID != id:
					users = append(users, a.SubjectID)
				}
			}
			return err
		})
		if err == nil {
			err = o.steps.Logins.SetAssignment(ctx, dev, users, groups)
		}
		t.add(err)
	}
	return t.result(user.DetailNothingAttached), nil
}

func (o *UserOffboardings) removeProfileAssignments(ctx context.Context, id uuid.UUID) (user.StepResult, error) {
	var assignments []uuid.UUID
	if err := o.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		var err error
		assignments, err = q.ListProfileAssignmentsOfUser(ctx, uuid.NullUUID{UUID: id, Valid: true})
		return err
	}); err != nil {
		return user.StepResult{}, err
	}
	var t tally
	for _, a := range assignments {
		t.add(o.steps.Privileges.DeleteAssignment(ctx, a))
	}
	return t.result(user.DetailNothingAttached), nil
}

// removeDeviceOwnership removes the user from the owners of every device through Devices.SetOwners (one
// device.owners_changed per device); the other owners stay.
func (o *UserOffboardings) removeDeviceOwnership(ctx context.Context, id uuid.UUID) (user.StepResult, error) {
	var devices []pgstore.ListOwnedDevicesOfUserRow
	if err := o.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		var err error
		devices, err = q.ListOwnedDevicesOfUser(ctx, pgstore.ListOwnedDevicesOfUserParams{UserID: id, MaxRows: offboardingItems})
		return err
	}); err != nil {
		return user.StepResult{}, err
	}
	var t tally
	for _, dev := range devices {
		var others []uuid.UUID
		err := o.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
			owners, err := listDeviceOwners(ctx, q, dev.ID)
			for _, u := range owners {
				if u.ID != id {
					others = append(others, u.ID)
				}
			}
			return err
		})
		if err == nil {
			_, err = o.steps.Devices.SetOwners(ctx, dev.ID, others)
		}
		t.add(err)
	}
	return t.result(user.DetailNothingAttached), nil
}

// rotateLocalAdmin issues rotate_admin_password to the step's stored target devices; the devices whose rotation
// failed are kept for a retry. A target that is no longer an active device is passed over: it cannot receive the
// command, and failing on it would block delete_user for good.
func (o *UserOffboardings) rotateLocalAdmin(ctx context.Context, prev user.StepResult) user.StepResult {
	var t tally
	var failed []uuid.UUID
	for _, dev := range prev.Retry {
		_, err := o.steps.LocalAdmin.Rotate(ctx, dev)
		if errors.Is(err, problem.InvalidState) || errors.Is(err, problem.NotFound) {
			continue
		}
		if err != nil {
			failed = append(failed, dev)
		}
		t.add(err)
	}
	r := t.result(user.DetailNothingAttached)
	r.Retry, r.Targeted = failed, true
	if prev.Skipped > 0 {
		r.Skipped = prev.Skipped
		if r.Status != user.StepFailed {
			r.Detail = user.DetailLimitReached
		}
	}
	return r
}

// revokeAPITokens revokes the live API tokens of the administrator accounts that are the user's identity: an account
// named like the user counts only when the identity provider confirms that its subject is the user.
func (o *UserOffboardings) revokeAPITokens(ctx context.Context, id uuid.UUID) (user.StepResult, error) {
	var u pgstore.AppUser
	var accounts []pgstore.AdminAccount
	if err := o.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		var err error
		if u, err = q.GetAppUser(ctx, id); err != nil {
			return notFound(err)
		}
		accounts, err = q.ListAdminAccountsByUsername(ctx, u.Username)
		return err
	}); err != nil {
		return user.StepResult{}, err
	}
	var creators []uuid.UUID
	unconfirmed := 0
	for _, a := range accounts {
		if u.AuthentikPk == "" {
			unconfirmed++
			continue
		}
		identity, _, found, err := o.dir.UserMembership(ctx, a.Username, a.AuthentikSub)
		if err != nil {
			return user.StepResult{}, err
		}
		switch {
		case !found:
			unconfirmed++
		case identity.PK == u.AuthentikPk:
			creators = append(creators, a.ID)
		}
	}
	if len(creators) == 0 {
		if unconfirmed > 0 {
			return user.StepResult{Status: user.StepSkipped, Detail: user.DetailUnconfirmedAdminAccount}, nil
		}
		return user.StepResult{Status: user.StepSkipped, Detail: user.DetailNoAdminAccount}, nil
	}
	var tokens []uuid.UUID
	if err := o.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		var err error
		tokens, err = q.ListLiveApiTokensOfCreators(ctx, creators)
		return err
	}); err != nil {
		return user.StepResult{}, err
	}
	var t tally
	for _, tok := range tokens {
		_, err := o.steps.APITokens.Revoke(ctx, tok)
		t.add(err)
	}
	r := t.result(user.DetailNothingAttached)
	if unconfirmed > 0 && r.Status != user.StepFailed {
		r.Detail = user.DetailUnconfirmedAdminAccount
	}
	return r, nil
}

// deleteUser deletes a local user through Users.Delete once every other step succeeded, and refuses while the user
// still owns a device or holds a direct login assignment (ADR 0059 decision 1).
func (o *UserOffboardings) deleteUser(ctx context.Context, rec UserOffboarding) (user.StepResult, error) {
	if !user.DeleteAllowed(rec.Results) {
		return user.StepResult{Status: user.StepFailed, Detail: user.DetailPreviousStepFailed}, nil
	}
	var u pgstore.AppUser
	var owned int64
	var logins []uuid.UUID
	err := o.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		var err error
		if u, err = q.GetAppUser(ctx, rec.UserID); err != nil {
			return err
		}
		if owned, err = q.CountOwnedDevicesOfUser(ctx, rec.UserID); err != nil {
			return err
		}
		logins, err = q.ListLoginAssignmentDevicesOfUser(ctx, rec.UserID)
		return err
	})
	switch {
	case db.IsNoRows(err):
		return user.StepResult{Status: user.StepSkipped, Detail: user.DetailAlreadyDeleted}, nil
	case err != nil:
		return user.StepResult{}, err
	case u.Source == user.SourceSynced:
		return user.StepResult{Status: user.StepSkipped, Detail: user.DetailOwnedUpstream}, nil
	case owned > 0 || len(logins) > 0:
		return user.StepResult{Status: user.StepFailed, Detail: user.DetailStillAttached}, nil
	}
	err = o.steps.Users.DeleteUnattached(ctx, rec.UserID)
	if errors.Is(err, problem.InvalidState) {
		return user.StepResult{Status: user.StepFailed, Detail: user.DetailStillAttached}, nil
	}
	if err != nil {
		return user.StepResult{}, err
	}
	return user.StepResult{Status: user.StepDone, Count: 1}, nil
}
