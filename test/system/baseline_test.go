package system

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"
)

// baselineCycle is one inventory cycle on the development stack: Fleet's policy interval (30 s in compose.dev.yaml),
// osquery's next distributed read and the worker's inventory round (PADDOCK_INVENTORY_SYNC_INTERVAL, 60 s), with
// margin.
const baselineCycle = 3 * time.Minute

// baselineToggleWait bounds one toggle phase. It is a cycle longer than the two the answers get: the agent may
// correct a state it manages (apt-daily-upgrade.timer, the time service) between two polls, and the gate sets it again.
const baselineToggleWait = 3 * baselineCycle

// baselineStateDir holds, per case, what the gate saved of the VM to restore it.
const baselineStateDir = "/root/paddock-baseline-gate"

// TestBaselineGates is the system gate of plan M21 §8 as amended 2026-12-09 e, on the VMs in parallel, each from a
// fresh base-installed with fleetd enrolled and the organization's baseline on without exceptions. It holds one case
// per check of the shipped catalog and fails first when the checks of listDeviceBaseline and its cases differ in
// either direction. Every check is answered within two inventory cycles. A toggle case sets the passing, the failing
// and again the passing state on the VM and sees each answer; the two consistency cases compare the answer with
// mokutil --sb-state and with whether / is on dm-crypt. The log has one line per check with the observed answers. The
// cleanup restores what the gate changed on the VM and switches the baseline off.
func TestBaselineGates(t *testing.T) {
	forEachVM(t, func(t *testing.T, s *Stack, vm *VM) {
		vm.Gate(t, "baseline")
		fleetd := vm.Together(t, "baseline", "fleetd release", func() string { return s.PublishFleetd(t) })
		vm.Fresh()
		// Fresh masks the distribution's apt timers (aptUnits); bl_auto_updates_active needs apt-daily-upgrade.timer,
		// and the agent never unmasks a timer. apt-daily.timer stays masked, so no package list refresh runs. The
		// timer's stamp is set to now before anything starts it: its persistent catch-up of the days-old snapshot,
		// delayed by up to RandomizedDelaySec, would otherwise run unattended-upgrade during the toggle phases.
		vm.Must("sudo systemctl unmask apt-daily-upgrade.timer && sudo touch /var/lib/systemd/timers/stamp-apt-daily-upgrade.timer")
		d := Install(t, s, vm, debDir(s))
		gateF1(t, d, fleetd)
		vm.Must("sudo systemctl start apt-daily-upgrade.timer")
		vm.Must("timeout 240 sh -c 'while systemctl is-active " + aptServices + " | grep -qx \"active\\|activating\"; do sleep 2; done'")
		vm.Together(t, "baseline", "baseline on", func() string {
			setBaseline(t, s, true)
			vm.AfterAll(t, func(t *testing.T) { setBaseline(t, s, false) })
			return ""
		})
		gateBaseline(t, d, baselineCases())
	})
}

// setBaseline switches the organization's baseline on or off, without exceptions in both cases.
func setBaseline(t *testing.T, s *Stack, on bool) {
	t.Helper()
	s.Call(t, http.MethodPut, "/api/v1/settings/baseline",
		map[string]any{"enabled": on, "exceptions": []map[string]string{}}, http.StatusOK)
}

// baselineCase is one gate case of TestBaselineGates (plan M21 amendment 2026-12-09 e decision 2). The shell steps run
// as root with $dir set to the case's directory below baselineStateDir.
type baselineCase struct {
	key string
	// save records the VM's state in $dir and fails when the case cannot be toggled on this VM; restore puts the
	// saved state back. fail and pass set the failing and the passing state; they are idempotent, because the gate
	// repeats them on every poll.
	save, fail, pass, restore string
	// expect makes the case a consistency case: it prints the answer the VM's state expects (passing or failing),
	// followed by the evidence.
	expect string
	// verify checks, in the failing and the passing state, the osquery value the check reads, in osquery's shell on
	// the VM (carried from the review of PDK-1174).
	verify func(t *testing.T, d *Device, state string)
}

// sysctlCase is the toggle case of a check that compares one kernel parameter.
func sysctlCase(key, name, failing, passing string) baselineCase {
	return baselineCase{
		key:     key,
		save:    "sysctl -n " + name + ` > "$dir/value"`,
		fail:    "sysctl -qw " + name + "=" + failing,
		pass:    "sysctl -qw " + name + "=" + passing,
		restore: "sysctl -qw " + name + `="$(cat "$dir/value")"`,
	}
}

// baselineCases are the gate cases, one per check of the shipped catalog (plan M21 §6.1 without the three SSH checks,
// which PDK-1196 adds together with their cases).
func baselineCases() []baselineCase {
	return []baselineCase{
		{
			key: "disk_encrypted",
			expect: `src=$(findmnt -nvo SOURCE /)
types=$(lsblk -nso TYPE "$src" | tr -s ' \n' ' ')
if lsblk -nso TYPE "$src" | grep -qw crypt; then echo "passing / on $src ($types)"; else echo "failing / on $src ($types)"; fi`,
		},
		{
			key: "bl_secure_boot_enabled",
			expect: `command -v mokutil >/dev/null || { echo "missing mokutil"; exit 0; }
state=$(mokutil --sb-state 2>&1 | head -n 1 || true)
case $state in "SecureBoot enabled"*) echo "passing mokutil: $state" ;; *) echo "failing mokutil: $state" ;; esac`,
		},
		{
			// Profiles of running processes are unloaded, too; the processes run on unconfined until the reload.
			key:  "bl_apparmor_enforcing",
			save: `command -v aa-teardown >/dev/null`,
			// aa-teardown on Ubuntu 24.04 can print "printf: I/O error" and exit non-zero while
			// no profile stays in enforce mode (seen on paddock-u2404, 2026-12-10); the step therefore judges by the
			// result, which is the failing condition of the check itself.
			fail: `if grep -q . /sys/kernel/security/apparmor/profiles; then teardown=$(aa-teardown 2>&1) || true; fi
if grep -q '(enforce)' /sys/kernel/security/apparmor/profiles; then
echo "profiles still in enforce mode after aa-teardown: ${teardown:-}" >&2; exit 1
fi`,
			pass:    `grep -q '(enforce)' /sys/kernel/security/apparmor/profiles || systemctl restart apparmor.service`,
			restore: `systemctl restart apparmor.service; systemctl try-restart snapd.apparmor.service || true`,
		},
		sysctlCase("bl_aslr_enabled", "kernel.randomize_va_space", "0", "2"),
		{
			key: "bl_auto_updates_active",
			save: `dpkg-query -W -f '${Status}' unattended-upgrades | grep -q 'ok installed'
systemctl is-active apt-daily-upgrade.timer > "$dir/active" || true`,
			fail: `if systemctl is-active -q apt-daily-upgrade.timer; then systemctl stop apt-daily-upgrade.timer; fi`,
			pass: `systemctl is-active -q apt-daily-upgrade.timer || systemctl start apt-daily-upgrade.timer`,
			restore: `if [ "$(cat "$dir/active")" = active ]; then systemctl start apt-daily-upgrade.timer
else systemctl stop apt-daily-upgrade.timer; fi`,
		},
		sysctlCase("bl_core_dumps_restricted", "fs.suid_dumpable", "2", "0"),
		sysctlCase("bl_dmesg_restricted", "kernel.dmesg_restrict", "0", "1"),
		{
			// The check reads the nftables ruleset the kernel enforces (plan M21 amendment 2026-12-10 a), so the gate
			// switches ufw for real. The 22/tcp rule is added in save, before any state: neither ufw --force enable nor
			// a restart of ufw.service may cut the gate's SSH connection. The failing state is the file-only one,
			// ENABLED=yes in ufw.conf with no rule loaded, because that is what separates the ruleset from the file.
			// The package is held meanwhile: an upgrade of ufw restarts the unit, which would load the rules while the
			// failing state is set.
			key: "bl_firewall_enabled",
			save: `command -v ufw >/dev/null
command -v nft >/dev/null
grep -q '^ENABLED=' /etc/ufw/ufw.conf
cp -p /etc/ufw/ufw.conf "$dir/ufw.conf"
if ufw status | grep -qx 'Status: active'; then echo active; else echo inactive; fi > "$dir/status"
if ufw show added | grep -qx 'ufw allow 22/tcp'; then echo yes; else echo no; fi > "$dir/rule"
apt-mark showhold ufw > "$dir/held"
apt-mark hold ufw >/dev/null
ufw allow 22/tcp >/dev/null`,
			fail: `ufw --force disable >/dev/null
grep -qx 'ENABLED=yes' /etc/ufw/ufw.conf || sed -i 's/^ENABLED=.*/ENABLED=yes/' /etc/ufw/ufw.conf`,
			pass: `ufw --force enable >/dev/null`,
			// Enabling or disabling comes before deleting the rule, so ufw never runs without 22/tcp in between.
			restore: `if [ "$(cat "$dir/status")" = active ]; then ufw --force enable >/dev/null; else ufw --force disable >/dev/null; fi
if [ "$(cat "$dir/rule")" = no ]; then ufw delete allow 22/tcp >/dev/null; fi
cp -p "$dir/ufw.conf" /etc/ufw/ufw.conf
if [ ! -s "$dir/held" ]; then apt-mark unhold ufw >/dev/null; fi`,
			verify: func(t *testing.T, d *Device, state string) {
				got := osqueryDaemonValues(t, d,
					"SELECT value AS v FROM nftables WHERE key = 'name' AND value = 'ufw-user-input' AND parent LIKE '%/chain';")
				t.Logf("%s: fleetd nftables chain-name rows ufw-user-input while %s: %q", d.Name, state, got)
				if want := map[string]int{"failing": 0, "passing": 1}[state]; len(got) != want {
					t.Errorf("%s: bl_firewall_enabled: fleetd's nftables table has %d chain-name rows ufw-user-input while %s, want %d",
						d.Name, len(got), state, want)
				}
				if state != "failing" {
					return
				}
				if enabled := d.MustRoot(`sed -n 's/^ENABLED=//p' /etc/ufw/ufw.conf`); enabled != "yes" {
					t.Errorf("%s: bl_firewall_enabled: /etc/ufw/ufw.conf has ENABLED=%q while failing, want the file-only state ENABLED=yes",
						d.Name, enabled)
				}
			},
		},
		sysctlCase("bl_ip_forwarding_disabled", "net.ipv4.ip_forward", "1", "0"),
		{
			// A placeholder package under one of the four names, never a real one: the check reads deb_packages only,
			// and a real legacy server would start listening on the VM. The epoch keeps the placeholder above the
			// version ranges other packages declare Breaks against (hostname: Breaks nis (<< 3.17-30)).
			key: "bl_legacy_services_absent",
			save: `if dpkg-query -W -f '${Status}\n' telnetd rsh-server nis tftpd-hpa 2>/dev/null | grep -q 'ok installed'; then
echo "a legacy package is installed before the gate" >&2; exit 1
fi`,
			fail: `if ! dpkg-query -W -f '${Status}' nis 2>/dev/null | grep -q 'ok installed'; then
mkdir -p "$dir/pkg/DEBIAN"
printf '%s\n' 'Package: nis' 'Version: 99:0.0.1~paddock.gate' 'Architecture: all' 'Maintainer: Paddock system gate <root@localhost>' \
  'Description: placeholder of the system gate TestBaselineGates' > "$dir/pkg/DEBIAN/control"
dpkg-deb --build "$dir/pkg" "$dir/nis.deb" >/dev/null
DEBIAN_FRONTEND=noninteractive apt-get install -y -q -o DPkg::Lock::Timeout=120 "$dir/nis.deb" >/dev/null
fi`,
			pass: `if dpkg-query -W -f '${Version}' nis 2>/dev/null | grep -q 'paddock.gate'; then
DEBIAN_FRONTEND=noninteractive apt-get purge -y -q -o DPkg::Lock::Timeout=120 nis >/dev/null
fi`,
			restore: `if dpkg-query -W -f '${Version}' nis 2>/dev/null | grep -q 'paddock.gate'; then
DEBIAN_FRONTEND=noninteractive apt-get purge -y -q -o DPkg::Lock::Timeout=120 nis >/dev/null
fi`,
		},
		{
			// daemon is a local account of every Ubuntu release with the shell nologin; a new account is not possible
			// while Himmelblau answers for every unknown name (useradd refuses it as existing).
			key: "bl_no_empty_passwords",
			save: `awk -F: '$1 == "daemon" { print $2 }' /etc/shadow > "$dir/hash"
test -s "$dir/hash"`,
			fail:    `usermod -p '' daemon`,
			pass:    `usermod -p "$(cat "$dir/hash")" daemon`,
			restore: `usermod -p "$(cat "$dir/hash")" daemon`,
			verify: func(t *testing.T, d *Device, state string) {
				got := osqueryValues(t, d, "SELECT password_status AS v FROM shadow WHERE username = 'daemon';")
				t.Logf("%s: osquery shadow.password_status of daemon while %s: %q", d.Name, state, got)
				if len(got) != 1 || (got[0] == "empty") != (state == "failing") {
					t.Errorf("%s: bl_no_empty_passwords: shadow.password_status of daemon is %q while %s", d.Name, got, state)
				}
			},
		},
		{
			key:  "bl_no_reboot_pending",
			save: `if [ -e /var/run/reboot-required ]; then cp -p /var/run/reboot-required "$dir/reboot-required"; fi`,
			fail: `[ -e /var/run/reboot-required ] || echo '*** System restart required ***' > /var/run/reboot-required`,
			pass: `rm -f /var/run/reboot-required`,
			restore: `if [ -e "$dir/reboot-required" ]; then cp -p "$dir/reboot-required" /var/run/reboot-required
else rm -f /var/run/reboot-required; fi`,
		},
		sysctlCase("bl_ptrace_restricted", "kernel.yama.ptrace_scope", "0", "1"),
		{
			// The failing state gives root a password nobody knows: the random input is never stored.
			key: "bl_root_account_locked",
			save: `awk -F: '$1 == "root" { print $2 }' /etc/shadow > "$dir/hash"
test -s "$dir/hash"
command -v openssl >/dev/null`,
			fail: `case $(awk -F: '$1 == "root" { print $2 }' /etc/shadow) in
'$'*) ;;
*) usermod -p "$(openssl passwd -6 "$(head -c 32 /dev/urandom | base64)")" root ;;
esac`,
			pass: `h=$(cat "$dir/hash")
case $h in '!'* | '*'*) ;; *) h="!$h" ;; esac
usermod -p "$h" root`,
			restore: `usermod -p "$(cat "$dir/hash")" root`,
			verify: func(t *testing.T, d *Device, state string) {
				got := osqueryValues(t, d, "SELECT password_status AS v FROM shadow WHERE username = 'root';")
				t.Logf("%s: osquery shadow.password_status of root while %s: %q", d.Name, state, got)
				usable := len(got) == 1 && (got[0] == "active" || got[0] == "empty")
				if len(got) != 1 || usable != (state == "failing") {
					t.Errorf("%s: bl_root_account_locked: shadow.password_status of root is %q while %s", d.Name, got, state)
				}
			},
		},
		{
			// Execute for others, not read: the hashes are never exposed, and the check fails on any bit for others.
			key:     "bl_shadow_permissions",
			save:    `stat -c %a /etc/shadow > "$dir/mode"`,
			fail:    `chmod o+x /etc/shadow`,
			pass:    `chmod o-rwx /etc/shadow`,
			restore: `chmod "$(cat "$dir/mode")" /etc/shadow`,
		},
		{
			// 0400 is stricter than 0440, so sudo keeps working while the check fails; the agent watches the content of
			// /etc/sudoers, not its mode.
			key:     "bl_sudoers_permissions",
			save:    `stat -c %a /etc/sudoers > "$dir/mode"`,
			fail:    `chmod 0400 /etc/sudoers`,
			pass:    `chmod 0440 /etc/sudoers`,
			restore: `chmod "$(cat "$dir/mode")" /etc/sudoers`,
		},
		{
			key: "bl_time_sync_active",
			save: `for u in systemd-timesyncd.service chrony.service; do
if systemctl is-active -q "$u"; then echo "$u"; fi
done > "$dir/active"`,
			fail: `for u in systemd-timesyncd.service chrony.service; do
if systemctl is-active -q "$u"; then systemctl stop "$u"; fi
done`,
			pass: `if ! systemctl is-active -q systemd-timesyncd.service && ! systemctl is-active -q chrony.service; then
u=$(head -n 1 "$dir/active")
systemctl start "${u:-systemd-timesyncd.service}"
fi`,
			restore: `for u in systemd-timesyncd.service chrony.service; do
if grep -qx "$u" "$dir/active"; then systemctl start "$u"; elif systemctl is-active -q "$u"; then systemctl stop "$u"; fi
done`,
		},
	}
}

// baselineKeyDiff returns the keys listDeviceBaseline lists without a gate case and the gate cases without a check,
// both sorted.
func baselineKeyDiff(listed, cases []string) (withoutCase, withoutCheck []string) {
	for _, k := range listed {
		if !slices.Contains(cases, k) {
			withoutCase = append(withoutCase, k)
		}
	}
	for _, k := range cases {
		if !slices.Contains(listed, k) {
			withoutCheck = append(withoutCheck, k)
		}
	}
	sort.Strings(withoutCase)
	sort.Strings(withoutCheck)
	return withoutCase, withoutCheck
}

// baselineScript is the shell script that runs step of every case that has one, each in its own subshell with set -e
// and $dir set to the case's directory below stateDir. A failing step prints "<key>: <its output>" and does not stop
// the others; a successful one prints nothing.
func baselineScript(stateDir string, cases []baselineCase, step func(baselineCase) string) string {
	var b strings.Builder
	for _, c := range cases {
		s := step(c)
		if s == "" {
			continue
		}
		fmt.Fprintf(&b, "if ! out=$( (set -e; dir=%s; mkdir -p \"$dir\"\n%s\n) 2>&1 ); then printf '%%s: %%s\\n' %s \"$out\"; fi\n",
			shellQuote(stateDir+"/"+c.key), s, shellQuote(c.key))
	}
	return b.String()
}

// The steps of the toggle cases as baselineScript runs them. A case's restore runs only after its save succeeded.
func saveStep(c baselineCase) string {
	if c.expect != "" {
		return ""
	}
	return c.save + "\ntouch \"$dir/.saved\""
}

func failStep(c baselineCase) string { return c.fail }

func passStep(c baselineCase) string { return c.pass }

func restoreStep(c baselineCase) string {
	if c.expect != "" {
		return ""
	}
	return "[ -e \"$dir/.saved\" ] || exit 0\n" + c.restore
}

// deviceBaseline is the device's answer per check from listDeviceBaseline.
func deviceBaseline(t *testing.T, d *Device) map[string]string {
	t.Helper()
	var page struct {
		Items []struct {
			Key    string `json:"key"`
			Result string `json:"result"`
		} `json:"items"`
		Total int `json:"total"`
	}
	res := d.s.Call(t, http.MethodGet, "/api/v1/devices/"+d.ID+"/baseline?page_size=100", nil, http.StatusOK)
	if err := json.Unmarshal(res.Body, &page); err != nil {
		t.Fatal(err)
	}
	if page.Total != len(page.Items) {
		t.Fatalf("%s: listDeviceBaseline has %d checks on one page of %d", d.Name, page.Total, len(page.Items))
	}
	out := make(map[string]string, len(page.Items))
	for _, it := range page.Items {
		out[it.Key] = it.Result
	}
	return out
}

// osqueryValues runs query in osquery's shell on the guest and returns column v of every row.
func osqueryValues(t *testing.T, d *Device, query string) []string {
	t.Helper()
	rows := osqueryShell(t, d, query)
	values := make([]string, 0, len(rows))
	for _, r := range rows {
		values = append(values, fmt.Sprint(r["v"]))
	}
	return values
}

// osqueryDaemonValues runs query through the extension socket of the running osqueryd on the guest and returns column
// v of every row. Tables of fleetd's extension (nftables) exist only there; osqueryShell starts a stand-alone shell.
func osqueryDaemonValues(t *testing.T, d *Device, query string) []string {
	t.Helper()
	out := d.MustRootIn([]byte(query), `pid=$(pgrep -xo osqueryd) || { echo "no osqueryd is running" >&2; exit 1; }
sock=$(tr '\0' '\n' < "/proc/$pid/cmdline" | sed -n 's/^--extensions_socket=//p' | head -n 1)
[ -n "$sock" ] || { echo "osqueryd $pid has no --extensions_socket" >&2; exit 1; }
q=$(cat)
out=$(/opt/orbit/bin/osqueryd/linux/stable/osqueryd -S --json --connect "$sock" "$q") || exit 1
printf '%s\n' "$out" | grep -v '^Connected to extension socket'`)
	var rows []map[string]any
	if err := json.Unmarshal([]byte(out), &rows); err != nil {
		t.Fatalf("%s: osquery through the daemon's extension socket answered %q: %v", d.Name, out, err)
	}
	values := make([]string, 0, len(rows))
	for _, r := range rows {
		values = append(values, fmt.Sprint(r["v"]))
	}
	return values
}

// gateBaseline runs the cases on the device of an organization with the baseline on and without exceptions.
func gateBaseline(t *testing.T, d *Device, cases []baselineCase) {
	keys := make([]string, 0, len(cases))
	for _, c := range cases {
		keys = append(keys, c.key)
	}
	listed := deviceBaseline(t, d)
	withoutCase, withoutCheck := baselineKeyDiff(mapKeys(listed), keys)
	if len(withoutCase) > 0 || len(withoutCheck) > 0 {
		t.Fatalf("%s: the shipped catalog and the gate cases differ: checks without a gate case %q, gate cases without a check %q",
			d.Name, withoutCase, withoutCheck)
	}

	start := time.Now()
	var answers map[string]string
	for {
		answers = deviceBaseline(t, d)
		if len(unanswered(answers)) == 0 {
			break
		}
		if time.Since(start) > 2*baselineCycle {
			t.Fatalf("%s: checks still unanswered after two inventory cycles (%s): %q", d.Name, 2*baselineCycle, unanswered(answers))
		}
		time.Sleep(15 * time.Second)
	}
	t.Logf("%s: every check answered after %s", d.Name, time.Since(start).Round(time.Second))

	report := map[string]string{}
	for _, c := range cases {
		if c.expect == "" {
			continue
		}
		evidence := d.MustRoot(c.expect)
		want, _, _ := strings.Cut(evidence, " ")
		report[c.key] = fmt.Sprintf("consistency: answered %s, the VM expects %s (%s)", answers[c.key], want, evidence)
		if answers[c.key] != want {
			t.Errorf("%s: %s answers %s, the VM expects %s (%s)", d.Name, c.key, answers[c.key], want, evidence)
		}
	}

	if out := d.MustRootIn([]byte(baselineScript(baselineStateDir, cases, saveStep)), "sh -s"); out != "" {
		d.MustRootIn([]byte(baselineScript(baselineStateDir, cases, restoreStep)), "sh -s")
		t.Fatalf("%s: toggle cases that cannot be set on this VM:\n%s", d.Name, out)
	}
	t.Cleanup(func() {
		if out := d.MustRootIn([]byte(baselineScript(baselineStateDir, cases, restoreStep)+"rm -rf "+baselineStateDir+"\n"), "sh -s"); out != "" {
			t.Errorf("%s: restoring the VM after the baseline gate:\n%s", d.Name, out)
		}
	})

	phases := []struct {
		state string
		step  func(baselineCase) string
	}{{"passing", passStep}, {"failing", failStep}, {"passing", passStep}}
	for i, p := range phases {
		reached := baselinePhase(t, d, cases, p.state, p.step)
		for _, c := range cases {
			if c.expect != "" {
				continue
			}
			sep := ", "
			if i == 0 {
				sep = fmt.Sprintf("toggle: answered %s; ", answers[c.key])
			}
			if took, ok := reached[c.key]; ok {
				report[c.key] += fmt.Sprintf("%s%s after %s", sep, p.state, took)
			} else {
				report[c.key] += fmt.Sprintf("%snot %s within %s", sep, p.state, baselineToggleWait)
			}
			if c.verify != nil && i > 0 {
				c.verify(t, d, p.state)
			}
		}
	}
	for _, c := range cases {
		t.Logf("%s: %s %s", d.Name, c.key, report[c.key])
	}
}

// baselinePhase sets the state (passing or failing) of every toggle case and polls listDeviceBaseline until each
// answers it or baselineToggleWait passed; it sets the state again before every poll. It returns, per case, how long
// its answer took, and fails the test for every case that did not answer it.
func baselinePhase(t *testing.T, d *Device, cases []baselineCase, state string, step func(baselineCase) string) map[string]time.Duration {
	t.Helper()
	script := baselineScript(baselineStateDir, cases, step)
	start := time.Now()
	reached := map[string]time.Duration{}
	reported := false
	for {
		if out := d.MustRootIn([]byte(script), "sh -s"); out != "" && !reported {
			t.Errorf("%s: setting the %s state:\n%s", d.Name, state, out)
			reported = true
		}
		answers := deviceBaseline(t, d)
		var pending []string
		for _, c := range cases {
			if _, ok := reached[c.key]; ok || c.expect != "" {
				continue
			}
			if answers[c.key] == state {
				reached[c.key] = time.Since(start).Round(time.Second)
			} else {
				pending = append(pending, c.key+"="+answers[c.key])
			}
		}
		if len(pending) == 0 {
			return reached
		}
		if time.Since(start) > baselineToggleWait {
			t.Errorf("%s: not %s within %s: %s", d.Name, state, baselineToggleWait, strings.Join(pending, ", "))
			return reached
		}
		time.Sleep(15 * time.Second)
	}
}

// unanswered returns the checks without an answer, sorted.
func unanswered(answers map[string]string) []string {
	var out []string
	for k, v := range answers {
		if v == "unanswered" {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func mapKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
