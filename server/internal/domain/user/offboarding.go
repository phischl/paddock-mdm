package user

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"
)

// Steps of a user offboarding (plan M20 decision 25, ADR 0059 decision 1), listed by OffboardingSteps in the order
// they run.
const (
	StepLockUser                 = "lock_user"
	StepRemoveGroupMemberships   = "remove_group_memberships"
	StepRemoveLoginAssignments   = "remove_login_assignments"
	StepRemoveProfileAssignments = "remove_profile_assignments"
	StepRemoveDeviceOwnership    = "remove_device_ownership"
	StepRotateLocalAdmin         = "rotate_local_admin"
	StepRevokeAPITokens          = "revoke_api_tokens"
	StepDeleteUser               = "delete_user"
)

// OffboardingSteps returns the closed list of offboarding steps in their fixed order: the device ownership is removed
// after the assignments and before the rotation, which still reaches the devices the user owned, and delete_user runs
// last, after everything that could still hold the user.
func OffboardingSteps() []string {
	return []string{StepLockUser, StepRemoveGroupMemberships, StepRemoveLoginAssignments, StepRemoveProfileAssignments,
		StepRemoveDeviceOwnership, StepRotateLocalAdmin, StepRevokeAPITokens, StepDeleteUser}
}

// Statuses of an offboarding step.
const (
	StepPending = "pending"
	StepDone    = "done"
	StepFailed  = "failed"
	StepSkipped = "skipped"
)

// States of an offboarding.
const (
	OffboardingRunning             = "running"
	OffboardingCompleted           = "completed"
	OffboardingCompletedWithErrors = "completed_with_errors"
)

// Details of a skipped or failed step besides the problem code of a failed use case.
const (
	DetailNothingAttached    = "nothing_attached"
	DetailAlreadyLocked      = "already_locked"
	DetailOwnedUpstream      = "owned_upstream"
	DetailStillAttached      = "still_attached"
	DetailPreviousStepFailed = "previous_step_failed"
	DetailNoAdminAccount     = "no_admin_account"
	DetailLimitReached       = "limit_reached"
	DetailAlreadyDeleted     = "already_deleted"
	// DetailInterrupted marks the steps a run left pending when it stopped without finishing (a restart of the
	// server); the worker's retention round closes such a run (plan M20 decision 28a).
	DetailInterrupted = "interrupted"
	// DetailUnconfirmedAdminAccount marks an administrator account named like the user whose identity the identity
	// provider cannot confirm: its API tokens are left alone.
	DetailUnconfirmedAdminAccount = "unconfirmed_admin_account"
)

// Reason length bounds of an offboarding (plan M20 decision 24).
const (
	OffboardingReasonMin = 2
	OffboardingReasonMax = 500
)

// Validation errors of an offboarding request.
var (
	ErrNoSteps        = errors.New("choose at least one step")
	ErrInvalidReason  = fmt.Errorf("reason must be %d to %d characters", OffboardingReasonMin, OffboardingReasonMax)
	ErrConfirmMissing = errors.New("confirm_username must be the user's name")
)

// StepResult is the outcome of one step of an offboarding as stored in its record.
type StepResult struct {
	Step   string `json:"step"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
	// Count is how many things the step changed (memberships removed, devices rotated, tokens revoked, ...).
	Count int `json:"count"`
	// Skipped counts the devices rotate_local_admin left out beyond its limit.
	Skipped int `json:"skipped,omitempty"`
	// Retry are the devices rotate_local_admin still has to rotate: all its targets until it ran, the failed ones
	// afterwards. They are stored before the first step runs, since the devices the user owned are no longer known
	// once the ownership was removed (plan M20 decision 25).
	Retry []uuid.UUID `json:"retry,omitempty"`
	// Targeted is set once rotate_local_admin's targets are stored in Retry and Skipped.
	Targeted bool `json:"targeted,omitempty"`
}

// NormalizeOffboardingSteps validates the chosen steps against the closed list and returns them once each, in the
// fixed order.
func NormalizeOffboardingSteps(steps []string) ([]string, error) {
	all := OffboardingSteps()
	for _, s := range steps {
		if !slices.Contains(all, s) {
			return nil, fmt.Errorf("unknown step %q", s)
		}
	}
	out := slices.DeleteFunc(all, func(s string) bool { return !slices.Contains(steps, s) })
	if len(out) == 0 {
		return nil, ErrNoSteps
	}
	return out, nil
}

// ValidateOffboardingReason trims the reason and checks its length in characters.
func ValidateOffboardingReason(reason string) (string, error) {
	reason = strings.TrimSpace(reason)
	if n := utf8.RuneCountInString(reason); n < OffboardingReasonMin || n > OffboardingReasonMax {
		return "", ErrInvalidReason
	}
	return reason, nil
}

// ConfirmOffboarding checks that the typed name is the user's name (surrounding spaces and letter case aside: names
// are UPNs, compared case-insensitively).
func ConfirmOffboarding(typed, username string) error {
	if NormalizeUsername(typed) != NormalizeUsername(username) {
		return ErrConfirmMissing
	}
	return nil
}

// PendingResults returns one pending result per step.
func PendingResults(steps []string) []StepResult {
	out := make([]StepResult, len(steps))
	for i, s := range steps {
		out[i] = StepResult{Step: s, Status: StepPending}
	}
	return out
}

// OffboardingState is the state of a finished offboarding: completed_with_errors when any step failed.
func OffboardingState(results []StepResult) string {
	if slices.ContainsFunc(results, func(r StepResult) bool { return r.Status == StepFailed }) {
		return OffboardingCompletedWithErrors
	}
	return OffboardingCompleted
}

// DeleteAllowed reports whether delete_user may run: only when every other step of the offboarding succeeded (plan
// M20 decision 24), so a user is never deleted while a failed step may still hold something of it.
func DeleteAllowed(results []StepResult) bool {
	return !slices.ContainsFunc(results, func(r StepResult) bool {
		return r.Step != StepDeleteUser && (r.Status == StepFailed || r.Status == StepPending)
	})
}

// FailedSteps returns the steps that failed, in order.
func FailedSteps(results []StepResult) []string {
	var out []string
	for _, r := range results {
		if r.Status == StepFailed {
			out = append(out, r.Step)
		}
	}
	return out
}

// InterruptPending marks the pending steps of an offboarding that stopped without finishing as failed.
func InterruptPending(results []StepResult) {
	for i := range results {
		if results[i].Status == StepPending {
			results[i].Status, results[i].Detail = StepFailed, DetailInterrupted
		}
	}
}

// ResultsByStep maps each step to its status, for the audit event of a finished offboarding.
func ResultsByStep(results []StepResult) map[string]string {
	out := make(map[string]string, len(results))
	for _, r := range results {
		out[r.Step] = r.Status
	}
	return out
}
