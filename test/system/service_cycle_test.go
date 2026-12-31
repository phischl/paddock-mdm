package system

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"
)

// serviceStopped is the audit code of a stopped or cycled protected service.
const serviceStopped = "device.tamper_service_stopped"

// cycleQuiet is how long a cycle must lie away from dpkg activity and own actions so that neither explains it: the
// agent groups dpkg entries up to 2 minutes apart into one run and looks 2 minutes around the cycle.
const cycleQuiet = 150 * time.Second

// TestServiceCycleGates proves PDK-1400 on both VMs from a fresh install with Himmelblau: a stop and start of
// himmelblaud between two checks is reported once with reason cycle, also when the agent itself restarted in between;
// a restart that a package upgrade explains (needrestart, a changed library) is not reported; a stop and start during
// package activity that does not explain it is reported with reason cycle_during_package_activity.
func TestServiceCycleGates(t *testing.T) {
	forEachVM(t, func(t *testing.T, s *Stack, vm *VM) {
		requireBreakGlass(t, s)
		vm.Gate(t, "service-cycle")
		vm.Fresh()
		w := newIdentityWorld(t, s, Install(t, s, vm, debDir(s)))
		d := w.Device
		d.Bind(t)
		w.waitHimmelblau(t)
		d.SetDriftInterval()
		d.AptInstall(600, "needrestart")
		cycleSettled(t, d)

		t.Run("C1 a zero-sleep stop and start between two passes is one cycle", func(t *testing.T) {
			d.Bind(t)
			seen := d.eventIDs(serviceStopped)
			cycleBetweenPasses(t, d)
			ev := d.waitNewEvent(t, serviceStopped, seen, 4*time.Minute, isHimmelblau)
			if ev["reason"] != "cycle" || ev["state"] != "inactive" {
				t.Errorf("%s: event %v, want state inactive and reason cycle", d.Name, ev)
			}
			cycleExactlyOne(t, d, seen)
		})

		t.Run("C2 a 10-second stop is one finding", func(t *testing.T) {
			d.Bind(t)
			cycleSettled(t, d)
			seen := d.eventIDs(serviceStopped)
			// A check may fall into the stop (a plain stop finding, no reason) or not (a cycle): either is one finding.
			d.Must("sudo systemctl stop himmelblaud.service && sleep 10 && sudo systemctl start himmelblaud.service")
			ev := d.waitNewEvent(t, serviceStopped, seen, 4*time.Minute, isHimmelblau)
			if r, ok := ev["reason"]; ev["state"] != "inactive" || (ok && r != "cycle") {
				t.Errorf("%s: event %v, want a plain stop or a cycle", d.Name, ev)
			}
			cycleExactlyOne(t, d, seen)
		})

		t.Run("C3 an upgrade that restarts himmelblaud is not reported", func(t *testing.T) {
			d.Bind(t)
			cycleSettled(t, d)
			seen := d.eventIDs(serviceStopped)
			before := himmelblauRun(d)
			d.Must("sudo apt-get update -q >/dev/null && sudo NEEDRESTART_MODE=a DEBIAN_FRONTEND=noninteractive apt-get -y -q upgrade >/tmp/upgrade.log 2>&1")
			if himmelblauRun(d) == before {
				// Nothing pending touched himmelblaud: another available version of a library it maps does.
				change := d.Must("sudo bash -c " + shellQuote(otherLibraryVersion))
				if change == "" {
					t.Fatalf("%s: no upgrade restarted himmelblaud and no library it maps has another version", d.Name)
				}
				t.Logf("%s: changing %s", d.Name, change)
				d.Must("sudo NEEDRESTART_MODE=a DEBIAN_FRONTEND=noninteractive apt-get install -y -q --allow-downgrades " + change + " >/tmp/upgrade.log 2>&1")
			}
			after := himmelblauRun(d)
			if after == before {
				t.Fatalf("%s: the package changes did not restart himmelblaud", d.Name)
			}
			waitReference(t, d, after)
			if ev := cycleEventsAfterPasses(t, d, seen); len(ev) != 0 {
				t.Errorf("%s: an attributable restart was reported: %v", d.Name, ev)
			}
		})

		t.Run("C4 a stop and start during unrelated package activity", func(t *testing.T) {
			d.Bind(t)
			cycleSettled(t, d)
			seen := d.eventIDs(serviceStopped)
			// A reinstall changes no package, so it never explains the cycle.
			d.Must("sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q --reinstall nano >/tmp/reinstall.log 2>&1")
			cycleBetweenPasses(t, d)
			ev := d.waitNewEvent(t, serviceStopped, seen, 4*time.Minute, isHimmelblau)
			if ev["reason"] != "cycle_during_package_activity" {
				t.Errorf("%s: event %v, want reason cycle_during_package_activity", d.Name, ev)
			}
			cycleExactlyOne(t, d, seen)
		})

		t.Run("C5 a restart while the agent is stopped is a cycle", func(t *testing.T) {
			d.Bind(t)
			cycleSettled(t, d)
			seen := d.eventIDs(serviceStopped)
			before := himmelblauRun(d)
			d.Must("sudo systemctl stop paddock-supervisor.service && sudo systemctl restart himmelblaud.service && sudo systemctl start paddock-supervisor.service")
			if himmelblauRun(d) == before {
				t.Fatalf("%s: himmelblaud was not restarted", d.Name)
			}
			ev := d.waitNewEvent(t, serviceStopped, seen, 5*time.Minute, isHimmelblau)
			if ev["reason"] != "cycle" {
				t.Errorf("%s: event %v, want reason cycle", d.Name, ev)
			}
			cycleExactlyOne(t, d, seen)
		})
	})
}

func isHimmelblau(p map[string]any) bool { return p["unit"] == "himmelblaud.service" }

// himmelblauRun is the InvocationID of himmelblaud's current run.
func himmelblauRun(d *Device) string {
	return d.Must("systemctl show -p InvocationID --value himmelblaud.service")
}

// waitReference waits until the agent kept run as himmelblaud's reference (login-runs.json, written when a pass sees
// a new run): a pass has seen it.
func waitReference(t *testing.T, d *Device, run string) {
	t.Helper()
	Until(t, d.Name+": the agent saw himmelblaud run "+run, 4*time.Minute, 3*time.Second, nil, func() bool {
		return d.Must("sudo grep -c '\"invocation\":\""+run+"\"' /var/lib/paddock/state/login-runs.json || true") == "1"
	})
}

// cycleSettled waits until a pass has seen himmelblaud's current run and no dpkg entry and no own action of Paddock
// on himmelblaud lies within cycleQuiet, so that only what a step does next explains or does not explain a cycle.
func cycleSettled(t *testing.T, d *Device) {
	t.Helper()
	waitReference(t, d, himmelblauRun(d))
	Until(t, d.Name+": no package activity or own action of the last "+cycleQuiet.String(), 15*time.Minute, 10*time.Second, nil, func() bool {
		age, err := strconv.Atoi(d.Must("sudo python3 -c " + shellQuote(quietAge)))
		return err == nil && time.Duration(age)*time.Second >= cycleQuiet
	})
}

// quietAge prints the seconds since the last dpkg log entry or the end of the last own action on himmelblaud,
// whichever is later.
const quietAge = `import calendar, json, time
last = 0
try:
    with open("/var/log/dpkg.log") as f:
        lines = [l for l in f if len(l) >= 19]
    if lines:
        last = time.mktime(time.strptime(lines[-1][:19], "%Y-%m-%d %H:%M:%S"))
except OSError:
    pass
try:
    for a in json.load(open("/var/lib/paddock/state/unit-actions.json")):
        if a["unit"] == "himmelblaud.service":
            last = max(last, calendar.timegm(time.strptime(a["until"][:19], "%Y-%m-%dT%H:%M:%S")))
except (OSError, ValueError, KeyError):
    pass
print(int(time.time() - last))
`

// cycleBetweenPasses stops and starts himmelblaud with no pass of the agent in between: the running agent is frozen
// (SIGSTOP, so it keeps its memory and is not restarted) once no command of it runs, the daemon is stopped and started,
// and the agent continues. No pass can see the daemon stopped, so the next one sees only the new run.
func cycleBetweenPasses(t *testing.T, d *Device) {
	t.Helper()
	// The script's EXIT trap continues the agent; a killed SSH session would skip it and leave the agent frozen.
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if out, err := d.SSH(ctx, nil, "sudo pkill -CONT -f '^/opt/paddock/agent/current/paddockd run' || true"); err != nil {
			t.Logf("%s: continuing the agent: %v: %s", d.Name, err, out)
		}
	})
	before := himmelblauRun(d)
	out := d.Must("sudo bash -c " + shellQuote(freezeAndCycle))
	if !strings.HasSuffix(out, "cycled") {
		t.Fatalf("%s: stop and start between two passes: %q", d.Name, out)
	}
	if himmelblauRun(d) == before {
		t.Fatalf("%s: himmelblaud kept its run", d.Name)
	}
}

// freezeAndCycle is cycleBetweenPasses on the device. A child of the agent that still runs (a systemctl show of a pass
// begun before the freeze) could see the stop, so the cycle waits until every child has exited; the agent's journal
// follower (journalctl --follow, the local administrator's logins) never exits and reads no unit.
const freezeAndCycle = `set -eu
p=$(pgrep -o -f '^/opt/paddock/agent/current/paddockd run')
kill -STOP "$p"
trap 'kill -CONT "$p"' EXIT
n=0
while ps --ppid "$p" -o stat=,comm= | awk '$1 !~ /^Z/ && $2 != "journalctl"' | grep -q .; do
  n=$((n + 1))
  [ "$n" -lt 300 ] || { echo "a command of the agent still runs"; exit 1; }
  sleep 0.2
done
systemctl stop himmelblaud.service
systemctl start himmelblaud.service
echo cycled
`

// cycleExactlyOne waits until a pass has seen himmelblaud's current run and two more passes went by, and fails unless
// exactly one finding of himmelblaud arrived since seen.
func cycleExactlyOne(t *testing.T, d *Device, seen []string) {
	t.Helper()
	waitReference(t, d, himmelblauRun(d))
	if ev := cycleEventsAfterPasses(t, d, seen); len(ev) != 1 {
		t.Errorf("%s: %d findings of himmelblaud, want exactly 1: %v", d.Name, len(ev), ev)
	}
}

// cycleEventsAfterPasses lets two drift passes (30 s on the VMs) go by with check-ins, so that a second finding would
// have arrived, and returns the findings of himmelblaud since seen. Waiting is the only way to prove an absence.
func cycleEventsAfterPasses(t *testing.T, d *Device, seen []string) []map[string]any {
	t.Helper()
	for range 3 {
		time.Sleep(30 * time.Second)
		d.Checkin()
	}
	time.Sleep(10 * time.Second)
	var out []map[string]any
	for _, e := range d.newEvents(serviceStopped, seen, isHimmelblau) {
		out = append(out, e.Params)
	}
	return out
}

// otherLibraryVersion prints "<package>=<version>" for a package of a library himmelblaud maps that the archive has
// in another version than the installed one; libc6 and libgcc-s1 are left alone.
const otherLibraryVersion = `p=$(systemctl show -p MainPID --value himmelblaud.service)
for pkg in $(grep -oE '/[^ ]+\.so[^ ]*' /proc/$p/maps | sort -u | xargs -r dpkg -S 2>/dev/null | cut -d: -f1 | sort -u | grep -vxE 'libc6|libgcc-s1'); do
  cur=$(dpkg-query -W -f='${Version}' "$pkg")
  alt=$(apt-cache madison "$pkg" | awk -F'|' '{gsub(/ /, "", $2); print $2}' | grep -vxF "$cur" | head -1)
  if [ -n "$alt" ]; then echo "$pkg=$alt"; exit 0; fi
done
`
