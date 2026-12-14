package user

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestNormalizeOffboardingStepsKeepsTheFixedOrder(t *testing.T) {
	got, err := NormalizeOffboardingSteps([]string{StepDeleteUser, StepRotateLocalAdmin, StepLockUser, StepRotateLocalAdmin,
		StepRemoveDeviceOwnership})
	want := []string{StepLockUser, StepRemoveDeviceOwnership, StepRotateLocalAdmin, StepDeleteUser}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("got %v, %v; want %v", got, err, want)
	}
	if all, err := NormalizeOffboardingSteps(OffboardingSteps()); err != nil || len(all) != 8 || all[0] != StepLockUser ||
		all[7] != StepDeleteUser {
		t.Fatalf("all steps: %v, %v", all, err)
	}
}

func TestNormalizeOffboardingStepsRefusesUnknownAndEmpty(t *testing.T) {
	if _, err := NormalizeOffboardingSteps([]string{StepLockUser, "retire_device"}); err == nil {
		t.Fatal("an unknown step was accepted")
	}
	if _, err := NormalizeOffboardingSteps(nil); !errors.Is(err, ErrNoSteps) {
		t.Fatalf("no steps: %v", err)
	}
}

func TestValidateOffboardingReason(t *testing.T) {
	for _, tc := range []struct {
		in string
		ok bool
	}{{"x", false}, {"  x  ", false}, {"ok", true}, {"ää", true}, {strings.Repeat("ä", 500), true}, {strings.Repeat("a", 501), false}} {
		if _, err := ValidateOffboardingReason(tc.in); (err == nil) != tc.ok {
			t.Errorf("reason of %d characters: %v", len([]rune(tc.in)), err)
		}
	}
}

func TestConfirmOffboarding(t *testing.T) {
	if err := ConfirmOffboarding(" Dave@Acme.test ", "dave@acme.test"); err != nil {
		t.Fatal(err)
	}
	if err := ConfirmOffboarding("erin@acme.test", "dave@acme.test"); !errors.Is(err, ErrConfirmMissing) {
		t.Fatalf("another name: %v", err)
	}
}

func TestDeleteAllowedOnlyAfterEveryOtherStepSucceeded(t *testing.T) {
	results := PendingResults([]string{StepLockUser, StepRemoveDeviceOwnership, StepDeleteUser})
	if DeleteAllowed(results) {
		t.Fatal("delete allowed while steps are pending")
	}
	results[0].Status, results[1].Status = StepDone, StepSkipped
	if !DeleteAllowed(results) {
		t.Fatal("delete refused after the other steps succeeded")
	}
	results[0].Status = StepFailed
	if DeleteAllowed(results) {
		t.Fatal("delete allowed after a failed step")
	}
}

func TestOffboardingStateAndInterruption(t *testing.T) {
	results := PendingResults([]string{StepLockUser, StepRevokeAPITokens})
	results[0].Status = StepDone
	InterruptPending(results)
	if results[1].Status != StepFailed || results[1].Detail != DetailInterrupted {
		t.Fatalf("interrupted: %+v", results[1])
	}
	if OffboardingState(results) != OffboardingCompletedWithErrors || !slices.Equal(FailedSteps(results), []string{StepRevokeAPITokens}) {
		t.Fatalf("state %s, failed %v", OffboardingState(results), FailedSteps(results))
	}
	results[1].Status = StepSkipped
	if OffboardingState(results) != OffboardingCompleted {
		t.Fatal("completed with a skipped step")
	}
	if m := ResultsByStep(results); m[StepLockUser] != StepDone || m[StepRevokeAPITokens] != StepSkipped {
		t.Fatalf("results %v", m)
	}
}
