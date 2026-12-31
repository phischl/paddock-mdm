package system

import (
	"errors"
	"strings"
	"testing"
)

func TestDescribePollUnit(t *testing.T) {
	got := describePoll("ak shell", "Traceback\nGroup.DoesNotExist: password hunter2 here\n", errors.New("exit status 1"), "hunter2", "")
	for _, want := range []string{"ak shell", "exit status 1", "Group.DoesNotExist", "<redacted>"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in %q", want, got)
		}
	}
	if strings.Contains(got, "hunter2") {
		t.Errorf("a secret is printed: %q", got)
	}
	if got := describePoll("bao status", "", nil); !strings.Contains(got, "(no output)") {
		t.Errorf("an empty output is not marked: %q", got)
	}
	long := strings.Repeat("x", 5000) + "END"
	if got := describePoll("ak shell", long, nil); !strings.Contains(got, "END") || len(got) > 4200 {
		t.Errorf("the output is not cut to its tail: %d bytes", len(got))
	}
}
