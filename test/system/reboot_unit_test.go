package system

import (
	"encoding/json"
	"errors"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"
)

// inhibitList is `systemd-inhibit --list --no-pager` on paddock-u2604 during the agent's first APT run (PDK-462),
// plus a delay inhibitor and a multi-word WHO.
const inhibitList = `WHO                          UID USER PID  COMM            WHAT                                                     WHY                                                   MODE
ModemManager                 0   root 812  ModemManager    sleep                                                    ModemManager needs to reset devices                   delay
APT                          0   root 5120 apt-get         shutdown:sleep                                           APT is installing or removing packages                block
Unattended Upgrades Shutdown 0   root 901  unattended-upgr shutdown                                                 Stop ongoing upgrades or perform upgrades before shutdown delay
GNOME Shell                  1000 ana  1500 gnome-shell     handle-power-key:handle-suspend-key:handle-lid-switch   GNOME handling keypresses                             block

4 inhibitors listed.
`

func TestShutdownBlockers(t *testing.T) {
	got := shutdownBlockers(inhibitList)
	want := []string{"APT 0 root 5120 apt-get shutdown:sleep APT is installing or removing packages block"}
	if !slices.Equal(got, want) {
		t.Fatalf("shutdownBlockers = %q, want %q", got, want)
	}
	if got := shutdownBlockers("0 inhibitors listed.\n"); len(got) != 0 {
		t.Fatalf("no inhibitors: got %q", got)
	}
	// A WHY that ends in "block" and mentions shutdown must not count without a WHAT column naming shutdown.
	if got := shutdownBlockers("x 0 root 1 x sleep keeps shutdown from a block\n"); len(got) != 0 {
		t.Fatalf("WHY text: got %q", got)
	}
}

func TestClassifyReboot(t *testing.T) {
	apt := []string{"APT 0 root 5120 apt-get shutdown:sleep APT is installing or removing packages block"}
	cases := []struct {
		name       string
		out        string
		code       int
		inhibitors []string
		want       rebootOutcome
	}{
		{"accepted", "", 0, nil, rebootAccepted},
		{"connection dropped by the shutdown", "Connection to 127.0.0.1 closed by remote host.", 255, nil, rebootAccepted},
		{"ssh killed while the guest went down", "", -1, nil, rebootAccepted},
		{"systemd 259 under APT's inhibitor", "Call to Reboot failed: Operation denied due to active block inhibitor", 1, apt, rebootInhibited},
		{"inhibitor message without a listed inhibitor", "Operation inhibited by \"APT\"", 1, nil, rebootInhibited},
		{"listed inhibitor with another message", "Failed to reboot", 1, apt, rebootInhibited},
		{"other refusal", "sudo: a password is required", 1, nil, rebootFailed},
	}
	for _, c := range cases {
		if got := classifyReboot(c.out, c.code, c.inhibitors); got != c.want {
			t.Errorf("%s: classifyReboot = %d, want %d", c.name, got, c.want)
		}
	}
}

func TestSSHExitCode(t *testing.T) {
	if got := sshExitCode(nil); got != 0 {
		t.Fatalf("nil: %d", got)
	}
	if got := sshExitCode(errors.New("not started")); got != -1 {
		t.Fatalf("other error: %d", got)
	}
	err := exec.Command("sh", "-c", "exit 3").Run()
	if got := sshExitCode(err); got != 3 {
		t.Fatalf("exit 3: %d", got)
	}
}

func TestSSHHandshakeFailedUnit(t *testing.T) {
	for name, tc := range map[string]struct {
		out  string
		want bool
	}{
		"kex reset":          {"kex_exchange_identification: read: Connection reset by peer\n", true},
		"kex reset by host":  {"Connection reset by 127.0.0.1 port 2222\n", true},
		"connection refused": {"ssh: connect to host 127.0.0.1 port 2222: Connection refused\n", true},
		"connect timeout":    {"ssh: connect to host 127.0.0.1 port 2222: Connection timed out\n", true},
		"banner timeout":     {"Connection timed out during banner exchange\n", true},
		"closed by remote":   {"Connection to 127.0.0.1 closed by remote host.\n", false},
		"drop mid-command":   {"client_loop: send disconnect: Connection reset by peer\n", false},
		"output then drop":   {"Removing obsolete files\nConnection to 127.0.0.1 closed by remote host.\n", false},
		"output then reset":  {"unpacking\nkex_exchange_identification: read: Connection reset by peer\n", false},
		"empty":              {"", true},
		"whitespace only":    {" \n", true},
		"closed by host":     {"Connection closed by 127.0.0.1 port 2222\n", true},
	} {
		t.Run(name, func(t *testing.T) {
			if got := sshHandshakeFailed(tc.out); got != tc.want {
				t.Fatalf("sshHandshakeFailed(%q) = %v, want %v", tc.out, got, tc.want)
			}
		})
	}
}

func TestShouldRetrySSHUnit(t *testing.T) {
	for name, tc := range map[string]struct {
		noRetry bool
		exit    int
		out     string
		want    bool
	}{
		"handshake":             {false, 255, "kex_exchange_identification: read: Connection reset by peer\n", true},
		"empty drop":            {false, 255, "", true},
		"no retry, handshake":   {true, 255, "kex_exchange_identification: read: Connection reset by peer\n", false},
		"no retry, empty drop":  {true, 255, "", false},
		"closed by remote host": {false, 255, "Connection to 127.0.0.1 closed by remote host.\n", false},
		"command failed, empty": {false, 1, "", false},
		"command succeeded":     {false, 0, "", false},
		"ssh not started":       {false, -1, "", false},
	} {
		t.Run(name, func(t *testing.T) {
			if got := shouldRetrySSH(tc.noRetry, tc.exit, tc.out); got != tc.want {
				t.Fatalf("shouldRetrySSH(%v, %d, %q) = %v, want %v", tc.noRetry, tc.exit, tc.out, got, tc.want)
			}
		})
	}
}

// TestRebootStateEditUnit: the reboot gates backdate times of reboot.json and keep every other field the agent wrote;
// a missing or malformed time is an error, not a zero time.
func TestRebootStateEditUnit(t *testing.T) {
	raw := []byte(`{"pending_since":"2026-12-09T10:00:00.123456789Z","deferrals_used":1,"warned":{"target":"2026-12-10T10:00:00Z","levels":[86400000000000]},"inhibited_since":"2026-12-09T11:00:00Z","last_notified":{"208074":"2026-12-09T10:01:00Z"}}`)
	since, err := rebootStateTime(raw, "inhibited_since")
	if err != nil || !since.Equal(time.Date(2026, 12, 9, 11, 0, 0, 0, time.UTC)) {
		t.Fatalf("rebootStateTime = %s, %v", since, err)
	}
	pending := time.Date(2026, 12, 1, 9, 30, 15, 999, time.FixedZone("CET", 3600))
	out, err := editRebootState(raw, map[string]time.Time{"pending_since": pending, "inhibited_since": since.Add(-24 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	var st rebootState
	if err := json.Unmarshal(out, &st); err != nil {
		t.Fatal(err)
	}
	if want := time.Date(2026, 12, 1, 8, 30, 15, 0, time.UTC); !st.PendingSince.Equal(want) {
		t.Errorf("pending_since %s, want %s (UTC, whole seconds)", st.PendingSince, want)
	}
	if st.InhibitedSince == nil || !st.InhibitedSince.Equal(time.Date(2026, 12, 8, 11, 0, 0, 0, time.UTC)) {
		t.Errorf("inhibited_since %v, want a day earlier", st.InhibitedSince)
	}
	if st.DeferralsUsed != 1 || len(st.Warned.Levels) != 1 || st.Warned.Levels[0] != 24*time.Hour {
		t.Errorf("untouched fields changed: %s", out)
	}
	if !strings.Contains(string(out), `"last_notified":{"208074":"2026-12-09T10:01:00Z"}`) {
		t.Errorf("last_notified lost: %s", out)
	}
	for _, bad := range []string{`{}`, `{"inhibited_since":null}`, `{"inhibited_since":"yesterday"}`, `not json`} {
		if _, err := rebootStateTime([]byte(bad), "inhibited_since"); err == nil {
			t.Errorf("rebootStateTime(%s) = nil error", bad)
		}
	}
	if _, err := editRebootState([]byte("not json"), nil); err == nil {
		t.Error("editRebootState of no JSON = nil error")
	}
}

// monitorLog is dbus-monitor output of ssNotifyMonitor: the connection line, a restart notice with the notification
// server's hand-on of it, two restart warnings (one in German) and a foreign notification whose body names the
// warning's summary.
const monitorLog = `signal time=1765274400.1 sender=org.freedesktop.DBus -> destination=:1.80 serial=2 path=/org/freedesktop/DBus; interface=org.freedesktop.DBus; member=NameAcquired
   string ":1.80"
method call time=1765274460.2 sender=:1.81 -> destination=:1.20 serial=7 path=/org/freedesktop/Notifications; interface=org.freedesktop.Notifications; member=Notify
   string "notify-send"
   uint32 0
   string ""
   string "Paddock: restart needed"
   string "Updates were installed that need a restart. Please restart this device when it suits you."
method call time=1765274460.3 sender=:1.20 -> destination=:1.10 serial=30 path=/org/freedesktop/Notifications; interface=org.freedesktop.Notifications; member=Notify
   string "notify-send"
   uint32 0
   string ""
   string "Paddock: restart needed"
   string "Updates were installed that need a restart. Please restart this device when it suits you."
method call time=1765274520.3 sender=:1.82 -> destination=:1.20 serial=7 path=/org/freedesktop/Notifications; interface=org.freedesktop.Notifications; member=Notify
   string "notify-send"
   uint32 0
   string ""
   string "Paddock: restart scheduled"
   string "This device restarts on 2026-12-09 10:15 to finish installing updates."
method call time=1765274580.4 sender=:1.83 -> destination=:1.20 serial=7 path=/org/freedesktop/Notifications; interface=org.freedesktop.Notifications; member=Notify
   string "notify-send"
   uint32 0
   string ""
   string "Paddock: Neustart geplant"
   string "Dieses Gerät startet neu."
method call time=1765274640.5 sender=:1.84 -> destination=:1.20 serial=7 path=/org/freedesktop/Notifications; interface=org.freedesktop.Notifications; member=Notify
   string "evolution"
   uint32 0
   string ""
   string "Mail"
   string "Paddock: restart scheduled soon"
`

// TestRebootNotificationsUnit: the gates count a notification by its summary argument only, in either language.
func TestRebootNotificationsUnit(t *testing.T) {
	if n := notificationCount(monitorLog, rebootNoticeSummaries); n != 1 {
		t.Errorf("notices %d, want 1", n)
	}
	if n := notificationCount(monitorLog, rebootWarningSummaries); n != 2 {
		t.Errorf("warnings %d, want 2", n)
	}
	if n := notificationCount("", rebootWarningSummaries); n != 0 {
		t.Errorf("empty log: %d", n)
	}
	// A notice the agent really sends twice must count twice, also when each one is handed on, so the gate fails.
	if n := notificationCount(doubledLog, rebootNoticeSummaries); n != 2 {
		t.Errorf("doubled notices %d, want 2", n)
	}
	// The agent sends each notification through a fresh notify-send connection, so a real double comes from two senders.
	twoSenders := strings.Replace(doubledLog, "time=1765274461.2 sender=:1.81", "time=1765274461.2 sender=:1.82", 1)
	if n := notificationCount(twoSenders, rebootNoticeSummaries); n != 2 {
		t.Errorf("doubled notices from two connections %d, want 2", n)
	}
}

// doubledLog is the same restart notice sent twice by one agent connection (:1.81), each handed on by the
// notification server (:1.20) to the shell (:1.10).
const doubledLog = `method call time=1765274460.2 sender=:1.81 -> destination=:1.20 serial=7 path=/org/freedesktop/Notifications; interface=org.freedesktop.Notifications; member=Notify
   string "notify-send"
   uint32 0
   string ""
   string "Paddock: restart needed"
method call time=1765274460.3 sender=:1.20 -> destination=:1.10 serial=30 path=/org/freedesktop/Notifications; interface=org.freedesktop.Notifications; member=Notify
   string "notify-send"
   uint32 0
   string ""
   string "Paddock: restart needed"
method call time=1765274461.2 sender=:1.81 -> destination=:1.20 serial=8 path=/org/freedesktop/Notifications; interface=org.freedesktop.Notifications; member=Notify
   string "notify-send"
   uint32 0
   string ""
   string "Paddock: restart needed"
method call time=1765274461.3 sender=:1.20 -> destination=:1.10 serial=31 path=/org/freedesktop/Notifications; interface=org.freedesktop.Notifications; member=Notify
   string "notify-send"
   uint32 0
   string ""
   string "Paddock: restart needed"
`
