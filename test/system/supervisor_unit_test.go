package system

import (
	"strings"
	"testing"
	"time"
)

// TestSupervisorRestartStorm is the system gate of plan M2b amendment 2026-12-08 (PDK-1137): eight restarts of the
// supervisor in a row, without reset-failed, must not trip systemd's start limit. The unit is active within 30 s, its
// agent runs below it, and the journal of the unit since the storm has no start-limit-hit.
func TestSupervisorRestartStorm(t *testing.T) {
	forEachVM(t, func(t *testing.T, s *Stack, vm *VM) {
		vm.Fresh()
		d := Install(t, s, vm, debDir(s))
		d.WaitEvent(t, "device.bundle_applied", 5*time.Minute, nil)

		since := d.MustRoot("date '+%Y-%m-%d %H:%M:%S'")
		d.MustRoot("for i in 1 2 3 4 5 6 7 8; do systemctl restart paddock-supervisor.service; done")

		Until(t, "supervisor active after the restart storm", 30*time.Second, 2*time.Second, nil, func() bool {
			return d.Must("systemctl is-active paddock-supervisor.service || true") == "active"
		})
		Until(t, "paddockd below the supervisor", 30*time.Second, 2*time.Second, nil, func() bool {
			pid := d.Must("systemctl show -p MainPID --value paddock-supervisor.service")
			return pid != "0" && d.Must("pgrep -x -P "+pid+" paddockd || true") != ""
		})
		journal := d.MustRoot("journalctl -u paddock-supervisor.service --since '" + since + "' --no-pager")
		if strings.Contains(journal, "start-limit-hit") {
			t.Fatalf("the journal of paddock-supervisor.service since %s contains start-limit-hit:\n%s", since, journal)
		}
	})
}
