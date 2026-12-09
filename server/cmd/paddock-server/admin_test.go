package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/problem"
)

func TestParseAdmin(t *testing.T) {
	for _, c := range []struct {
		args []string
		want adminCommand
	}{
		{[]string{"bump-bundle-seq", "--by", "1000000"}, adminCommand{name: "bump-bundle-seq", by: 1000000}},
		{[]string{"bump-bundle-seq", "--by=1"}, adminCommand{name: "bump-bundle-seq", by: 1}},
		{[]string{"bump-bundle-seq", "--by", "1000000000"}, adminCommand{name: "bump-bundle-seq", by: 1000000000}},
		{[]string{"raise-bundle-seq", "--at-least", "2000003"}, adminCommand{name: "raise-bundle-seq", atLeast: 2000003}},
		{[]string{"raise-bundle-seq", "--at-least=1"}, adminCommand{name: "raise-bundle-seq", atLeast: 1}},
		{[]string{"raise-bundle-seq", "--at-least", "1000000000000"}, adminCommand{name: "raise-bundle-seq", atLeast: 1000000000000}},
		{[]string{"record-bundle-prune", "--keep", "2", "--listed", "10", "--devices", "3", "--selected", "4", "--deleted", "4", "--failed", "0"},
			adminCommand{name: "record-bundle-prune", prune: app.BundlePrune{Keep: 2, Listed: 10, Devices: 3, Selected: 4, Deleted: 4}}},
		{[]string{"record-bundle-prune", "--failed=1", "--deleted=2", "--selected=3", "--devices=0", "--listed=3", "--keep=1000"},
			adminCommand{name: "record-bundle-prune", prune: app.BundlePrune{Keep: 1000, Listed: 3, Selected: 3, Deleted: 2, Failed: 1}}},
		{[]string{"record-bundle-prune", "--check"}, adminCommand{name: "record-bundle-prune", check: true}},
		{[]string{"recompile", "--all"}, adminCommand{name: "recompile"}},
		{[]string{"rebuild-cache"}, adminCommand{name: "rebuild-cache"}},
		{[]string{"security-review"}, adminCommand{name: "security-review"}},
		{[]string{"end-sessions"}, adminCommand{name: "end-sessions"}},
		{[]string{"allowlist", "show"}, adminCommand{name: "allowlist", sub: "show"}},
		{[]string{"allowlist", "disable"}, adminCommand{name: "allowlist", sub: "disable"}},
		{[]string{"allowlist", "add", "--cidr", "203.0.113.0/24", "--label", "host"}, adminCommand{name: "allowlist", sub: "add", cidr: "203.0.113.0/24", label: "host"}},
		{[]string{"allowlist", "add", "--label=office vpn", "--cidr=2001:db8::/32"}, adminCommand{name: "allowlist", sub: "add", cidr: "2001:db8::/32", label: "office vpn"}},
		{[]string{"agent-release", "--version", "1.2.0", "--dir", "/release"}, adminCommand{name: "agent-release", version: "1.2.0", dir: "/release"}},
		{[]string{"agent-release", "--dir=/r", "--version=0.1.0-alpha.1"}, adminCommand{name: "agent-release", version: "0.1.0-alpha.1", dir: "/r"}},
		{[]string{"agent-rollout", "--version", "1.2.0"}, adminCommand{name: "agent-rollout", version: "1.2.0"}},
		{[]string{"agent-rollout", "--version=1.2.0", "--waves", "1, 10,50,100", "--min-wave-minutes", "90",
			"--failure-threshold-percent", "5", "--failure-threshold-min=2"}, adminCommand{name: "agent-rollout", version: "1.2.0",
			rollout: app.RolloutOptions{Waves: []int{1, 10, 50, 100}, MinWaveMinutes: ptr(90), FailureThresholdPercent: ptr(5),
				FailureThresholdMin: ptr(2)}}},
		{[]string{"agent-rollout", "--version", "1.2.0", "--waves", "50,10"}, adminCommand{name: "agent-rollout", version: "1.2.0",
			rollout: app.RolloutOptions{Waves: []int{50, 10}}}},
		{[]string{"agent-rollout-halt", "--version", "0.1.0-alpha.6"}, adminCommand{name: "agent-rollout-halt", version: "0.1.0-alpha.6"}},
		{[]string{"agent-rollout-resume", "--version=0.1.0-alpha.6"}, adminCommand{name: "agent-rollout-resume", version: "0.1.0-alpha.6"}},
		{[]string{"auto-unseal", "show"}, adminCommand{name: "auto-unseal", sub: "show"}},
		{[]string{"auto-unseal", "verify"}, adminCommand{name: "auto-unseal", sub: "verify"}},
		{[]string{"auto-unseal", "disable"}, adminCommand{name: "auto-unseal", sub: "disable"}},
		{[]string{"upgrade-check", "--target-version", "0.1.0-alpha.9"}, adminCommand{name: "upgrade-check", version: "0.1.0-alpha.9"}},
		{[]string{"upgrade-check", "--json", "--target-version=0.1.0-alpha.9"}, adminCommand{name: "upgrade-check", version: "0.1.0-alpha.9", json: true}},
		{[]string{"enrolment-link", "--username", "root@example.test"}, adminCommand{name: "enrolment-link", user: "root@example.test"}},
		{[]string{"enrolment-link", "--username=root@example.test"}, adminCommand{name: "enrolment-link", user: "root@example.test"}},
		{[]string{"four-eyes", "disable", "--org", "acme", "--reason", "second admin left"}, adminCommand{name: "four-eyes", sub: "disable", org: "acme", reason: "second admin left"}},
	} {
		got, err := parseAdmin(c.args)
		if err != nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("parseAdmin(%q) = %+v, %v; want %+v", c.args, got, err, c.want)
		}
	}
	for _, args := range [][]string{
		nil, {"unknown"}, {"bump-bundle-seq"}, {"bump-bundle-seq", "--by", "0"}, {"bump-bundle-seq", "--by", "-5"},
		{"bump-bundle-seq", "--by", "1000000001"}, {"bump-bundle-seq", "--by", "x"}, {"bump-bundle-seq", "--by", "5", "extra"},
		{"raise-bundle-seq"}, {"raise-bundle-seq", "--at-least", "0"}, {"raise-bundle-seq", "--at-least", "-5"},
		{"raise-bundle-seq", "--at-least", "1000000000001"}, {"raise-bundle-seq", "--at-least", "x"},
		{"raise-bundle-seq", "--by", "5"}, {"raise-bundle-seq", "--at-least", "5", "extra"},
		{"record-bundle-prune", "--listed", "5", "--devices", "1", "--selected", "2", "--deleted", "2", "--failed", "0"},
		{"record-bundle-prune", "--keep", "2", "--devices", "1", "--selected", "2", "--deleted", "2", "--failed", "0"},
		{"record-bundle-prune", "--keep", "2", "--listed", "5", "--selected", "2", "--deleted", "2", "--failed", "0"},
		{"record-bundle-prune", "--keep", "2", "--listed", "5", "--devices", "1", "--deleted", "2", "--failed", "0"},
		{"record-bundle-prune", "--keep", "2", "--listed", "5", "--devices", "1", "--selected", "2", "--failed", "0"},
		{"record-bundle-prune", "--keep", "2", "--listed", "5", "--devices", "1", "--selected", "2", "--deleted", "2"},
		{"record-bundle-prune"}, {"record-bundle-prune", "--check", "--keep", "2"}, {"record-bundle-prune", "--by", "x"},
		{"record-bundle-prune", "--check", "extra"}, {"record-bundle-prune", "--keep", "2", "--listed", "1", "--devices", "1", "--selected", "1", "--deleted", "1"},
		{"record-bundle-prune", "--keep", "1", "--listed", "1", "--devices", "1", "--selected", "1", "--deleted", "1", "--failed", "0"},
		{"record-bundle-prune", "--keep", "1001", "--listed", "1", "--devices", "1", "--selected", "1", "--deleted", "1", "--failed", "0"},
		{"record-bundle-prune", "--keep", "2", "--listed", "1", "--devices", "1", "--selected", "2", "--deleted", "1", "--failed", "0"},
		{"record-bundle-prune", "--keep", "2", "--listed", "5", "--devices", "1", "--selected", "2", "--deleted", "2", "--failed", "1"},
		{"record-bundle-prune", "--keep", "2", "--listed", "-1", "--devices", "1", "--selected", "0", "--deleted", "0", "--failed", "0"},
		{"record-bundle-prune", "--keep", "2", "--listed", "x", "--devices", "1", "--selected", "0", "--deleted", "0", "--failed", "0"},
		{"record-bundle-prune", "--keep", "2", "--listed", "1000000001", "--devices", "1", "--selected", "0", "--deleted", "0", "--failed", "0"},
		{"record-bundle-prune", "--keep", "2", "--keep", "3", "--listed", "1", "--devices", "1", "--selected", "0", "--deleted", "0", "--failed", "0"},
		{"recompile"}, {"recompile", "--all", "x"}, {"recompile", "--some"}, {"rebuild-cache", "--all"}, {"security-review", "x"},
		{"end-sessions", "--all"},
		{"upgrade-check"}, {"upgrade-check", "--json"}, {"upgrade-check", "0.1.0-alpha.9"},
		{"upgrade-check", "--target-version", "0.1.0-alpha.9", "extra"}, {"upgrade-check", "--target-version", "a", "--target-version", "b"},
		{"allowlist"}, {"allowlist", "list"}, {"allowlist", "show", "x"}, {"allowlist", "disable", "--all"},
		{"allowlist", "add"}, {"allowlist", "add", "--cidr", "203.0.113.0/24"}, {"allowlist", "add", "--label", "host"},
		{"allowlist", "add", "--cidr", "203.0.113.0/24", "--label", "host", "extra"},
		{"agent-release"}, {"agent-release", "--version", "1.0.0"}, {"agent-release", "--dir", "/r"},
		{"agent-release", "--version", "1.0.0", "--dir", "/r", "extra"}, {"agent-release", "--version", "1.0.0", "--dir", "/r", "--publish"},
		{"agent-rollout"}, {"agent-rollout", "1.2.0"}, {"agent-rollout", "--version", "1.2.0", "extra"},
		{"agent-rollout", "--version", "1.2.0", "--waves", "1,x"}, {"agent-rollout", "--version", "1.2.0", "--waves", ""},
		{"agent-rollout", "--version", "1.2.0", "--min-wave-minutes", "1h"}, {"agent-rollout", "--version", "1.2.0", "--publish"},
		{"agent-rollout", "--waves", "100"}, {"agent-rollout-halt"}, {"agent-rollout-halt", "--version", "1.2.0", "extra"},
		{"agent-rollout-halt", "--version", "1.2.0", "--waves", "100"},
		{"agent-rollout", "--version", "1.2.3", "--version", "9.9.9"}, {"agent-rollout", "--version=1.2.3", "--waves", "100", "--version=9.9.9"},
		{"agent-rollout", "--version", "", "--version", "9.9.9"}, {"agent-rollout-halt", "--version", "1.2.3", "--version", "9.9.9"},
		{"agent-rollout-resume"}, {"agent-rollout-resume", "1.2.0"}, {"agent-rollout-resume", "--version", "1.2.0", "extra"},
		{"agent-rollout-resume", "--version", "1.2.0", "--waves", "100"}, {"agent-rollout-resume", "--version", "1.2.3", "--version", "9.9.9"},
		{"auto-unseal"}, {"auto-unseal", "enable"}, {"auto-unseal", "show", "x"}, {"auto-unseal", "--force"},
		{"enrolment-link"}, {"enrolment-link", "root@example.test"}, {"enrolment-link", "--username", ""},
		{"enrolment-link", "--username", " "}, {"enrolment-link", "--username", "a", "--username", "b"},
		{"enrolment-link", "--username", "a", "extra"}, {"enrolment-link", "--user", "a"},
		{"four-eyes"}, {"four-eyes", "enable", "--org", "acme", "--reason", "x"}, {"four-eyes", "disable", "--org", "acme"},
		{"four-eyes", "disable", "--reason", "x"}, {"four-eyes", "disable", "--org", "acme", "--reason", " "},
		{"four-eyes", "disable", "--org", "a", "--org", "b", "--reason", "x"}, {"four-eyes", "disable", "--org", "acme", "--reason", "x", "extra"},
	} {
		if _, err := parseAdmin(args); !errors.Is(err, errUsage) {
			t.Errorf("parseAdmin(%q) = %v, want a usage error", args, err)
		}
	}
}

func ptr(n int) *int { return &n }

func TestWriteUpgradeCheck(t *testing.T) {
	r := app.UpgradeCheckReport{
		GeneratedAt: time.Date(2026, 11, 4, 10, 0, 0, 0, time.UTC), TargetVersion: "0.1.0-alpha.9",
		Window:        []string{"0.1.0-alpha.7", "0.1.0-alpha.8", "0.1.0-alpha.9"},
		Items:         []app.UpgradeCheckItem{{Name: "migrations", Status: "PASS", Detail: "ok"}, {Name: "agents", Status: "FAIL", Detail: "7 of 120"}},
		AgentsOutside: []app.OutdatedAgent{{DeviceID: uuid.MustParse("0192f0c4-0000-7000-8000-000000000001"), Hostname: "lt-01", AgentVersion: "0.1.0-alpha.6"}},
	}
	var table bytes.Buffer
	if err := writeUpgradeCheck(&table, r, false); err != nil {
		t.Fatal(err)
	}
	if got := table.String(); !strings.Contains(got, "agent window: 0.1.0-alpha.7, 0.1.0-alpha.8, 0.1.0-alpha.9") ||
		!strings.Contains(got, "FAIL  agents      7 of 120") {
		t.Errorf("table:\n%s", got)
	}
	var doc bytes.Buffer
	if err := writeUpgradeCheck(&doc, r, true); err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		TargetVersion string   `json:"target_version"`
		Window        []string `json:"window"`
		Items         []struct {
			Name, Status, Detail string
		} `json:"items"`
		AgentsOutside []struct {
			DeviceID     string `json:"device_id"`
			Hostname     string `json:"hostname"`
			AgentVersion string `json:"agent_version"`
		} `json:"agents_outside"`
	}
	if err := json.Unmarshal(doc.Bytes(), &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.TargetVersion != "0.1.0-alpha.9" || len(parsed.Window) != 3 || len(parsed.Items) != 2 || parsed.Items[1].Status != "FAIL" ||
		len(parsed.AgentsOutside) != 1 || parsed.AgentsOutside[0].Hostname != "lt-01" || parsed.AgentsOutside[0].DeviceID == "" {
		t.Errorf("json: %s", doc.String())
	}
}

// fakeEnrolmentLinks answers CreateCLI with link or err.
type fakeEnrolmentLinks struct {
	link app.EnrolmentLink
	err  error
	got  string
}

func (f *fakeEnrolmentLinks) CreateCLI(_ context.Context, username string) (app.EnrolmentLink, error) {
	f.got = username
	return f.link, f.err
}

// TestRunEnrolmentLink: the host command prints the link once with its expiry; a refusal prints nothing.
func TestRunEnrolmentLink(t *testing.T) {
	links := &fakeEnrolmentLinks{link: app.EnrolmentLink{Link: "https://auth.example.test/if/flow/paddock-recovery/?flow_token=x",
		ExpiresAt: time.Date(2026, 11, 15, 10, 0, 0, 0, time.UTC)}}
	var out bytes.Buffer
	if err := runEnrolmentLink(context.Background(), links, "root@example.test", &out); err != nil {
		t.Fatal(err)
	}
	want := "sign-in setup link for root@example.test (valid until 2026-11-15T10:00:00Z, usable once; every older link of the account no longer works):\n" +
		"https://auth.example.test/if/flow/paddock-recovery/?flow_token=x\n"
	if out.String() != want || links.got != "root@example.test" {
		t.Fatalf("output %q for %q, want %q", out.String(), links.got, want)
	}
	links.err = app.ErrNoPortalRole
	out.Reset()
	if err := runEnrolmentLink(context.Background(), links, "plain@acme.test", &out); !errors.Is(err, app.ErrNoPortalRole) ||
		out.Len() != 0 {
		t.Fatalf("refusal: %v, output %q", err, out.String())
	}
	// The older links could not be ended (plan M12h-2 amendment f): no link is printed.
	links.err = problem.UpstreamUnavailable
	if err := runEnrolmentLink(context.Background(), links, "root@example.test", &out); !errors.Is(err, problem.UpstreamUnavailable) ||
		out.Len() != 0 {
		t.Fatalf("older links not ended: %v, output %q", err, out.String())
	}
	// An account connected to an upstream source (plan M12h-2 amendment f addendum point 1): the command says why the
	// link sets up only the passkey.
	links.err, links.link.PasskeyOnly = nil, true
	if err := runEnrolmentLink(context.Background(), links, " synced@example.test ", &out); err != nil {
		t.Fatal(err)
	}
	want = "synced@example.test signs in with the password of its upstream identity source: the link sets up only the passkey\n" +
		"sign-in setup link for synced@example.test (valid until 2026-11-15T10:00:00Z, usable once; every older link of the account no longer works):\n" +
		"https://auth.example.test/if/flow/paddock-recovery/?flow_token=x\n"
	if out.String() != want {
		t.Fatalf("passkey-only output %q, want %q", out.String(), want)
	}
}

type fakeFourEyes struct {
	slug, reason string
	err          error
}

func (f *fakeFourEyes) DisableByPlatform(_ context.Context, slug, reason string) error {
	f.slug, f.reason = slug, reason
	return f.err
}

func TestRunFourEyesDisable(t *testing.T) {
	f := &fakeFourEyes{}
	var out bytes.Buffer
	cmd := adminCommand{name: "four-eyes", sub: "disable", org: "acme", reason: " second admin left "}
	if err := runFourEyesDisable(context.Background(), f, cmd, &out); err != nil {
		t.Fatal(err)
	}
	if f.slug != "acme" || f.reason != "second admin left" || out.String() != "four-eyes approval is off for acme\n" {
		t.Fatalf("disabled %q with %q, output %q", f.slug, f.reason, out.String())
	}
	f.err = app.ErrUnknownOrganization
	out.Reset()
	if err := runFourEyesDisable(context.Background(), f, cmd, &out); !errors.Is(err, app.ErrUnknownOrganization) || out.Len() != 0 {
		t.Fatalf("unknown organization: %v, output %q", err, out.String())
	}
}
