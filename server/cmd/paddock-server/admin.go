package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/server/internal/adapters/authentik"
	"github.com/phischl/paddock-mdm/server/internal/allowlistcache"
	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/buildinfo"
	"github.com/phischl/paddock-mdm/server/internal/config"
	"github.com/phischl/paddock-mdm/server/internal/devicecache"
	"github.com/phischl/paddock-mdm/server/internal/domain/autounseal"
	"github.com/phischl/paddock-mdm/server/internal/platform/bao"
	"github.com/phischl/paddock-mdm/server/internal/platform/db"
	"github.com/phischl/paddock-mdm/server/internal/platform/migrate"
	"github.com/phischl/paddock-mdm/server/internal/platform/valkey"
	"github.com/phischl/paddock-mdm/server/internal/problem"
	"github.com/phischl/paddock-mdm/server/internal/sessions"
	adminhttp "github.com/phischl/paddock-mdm/server/internal/transport/http/admin"
	"github.com/phischl/paddock-mdm/server/internal/worker"
)

// adminCommand is a parsed paddock-server admin command line (plan M6c decision 20; allowlist: plan M7a decision 21;
// agent-release: plan M7b decision 31; auto-unseal: plan M8u decision 8; agent-rollout, agent-rollout-halt,
// agent-rollout-resume: ADR 0034 amendment 2026-10-26; upgrade-check: plan M16 decision 4; enrolment-link: ADR 0053
// decision 1).
type adminCommand struct {
	name    string             // bump-bundle-seq | raise-bundle-seq | recompile | rebuild-cache | allowlist | agent-release | agent-rollout | agent-rollout-halt | agent-rollout-resume | security-review | end-sessions | auto-unseal | upgrade-check | record-bundle-prune | enrolment-link | four-eyes
	by      int64              // bump-bundle-seq only
	atLeast int64              // raise-bundle-seq only
	sub     string             // allowlist: show | disable | add; auto-unseal: show | verify | disable
	cidr    string             // allowlist add
	label   string             // allowlist add
	version string             // agent-release, agent-rollout, agent-rollout-halt, agent-rollout-resume
	dir     string             // agent-release
	rollout app.RolloutOptions // agent-rollout
	json    bool               // upgrade-check
	prune   app.BundlePrune    // record-bundle-prune
	check   bool               // record-bundle-prune --check
	user    string             // enrolment-link
	org     string             // four-eyes disable
	reason  string             // four-eyes disable
}

// parseAdmin parses the arguments after "admin"; every error is a usage error.
func parseAdmin(args []string) (adminCommand, error) {
	if len(args) == 0 {
		return adminCommand{}, errUsage
	}
	cmd := adminCommand{name: args[0]}
	fs := flag.NewFlagSet("admin "+args[0], flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	switch cmd.name {
	case "bump-bundle-seq":
		by := fs.String("by", "", "")
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 || *by == "" {
			return adminCommand{}, errUsage
		}
		n, err := strconv.ParseInt(*by, 10, 64)
		if err != nil || n < app.MinBundleSeqBump || n > app.MaxBundleSeqBump {
			return adminCommand{}, errUsage
		}
		cmd.by = n
	case "raise-bundle-seq":
		at := fs.String("at-least", "", "")
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 || *at == "" {
			return adminCommand{}, errUsage
		}
		n, err := strconv.ParseInt(*at, 10, 64)
		if err != nil || n < app.MinBundleSeqAtLeast || n > app.MaxBundleSeqAtLeast {
			return adminCommand{}, errUsage
		}
		cmd.atLeast = n
	case "record-bundle-prune":
		if err := parseBundlePrune(&cmd, args[1:]); err != nil {
			return adminCommand{}, err
		}
	case "recompile":
		all := fs.Bool("all", false, "")
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 || !*all {
			return adminCommand{}, errUsage
		}
	case "rebuild-cache", "security-review", "end-sessions":
		if len(args) != 1 {
			return adminCommand{}, errUsage
		}
	case "allowlist":
		if len(args) < 2 {
			return adminCommand{}, errUsage
		}
		cmd.sub = args[1]
		switch cmd.sub {
		case "show", "disable":
			if len(args) != 2 {
				return adminCommand{}, errUsage
			}
		case "add":
			fs := flag.NewFlagSet("admin allowlist add", flag.ContinueOnError)
			fs.SetOutput(io.Discard)
			cidr := fs.String("cidr", "", "")
			label := fs.String("label", "", "")
			if fs.Parse(args[2:]) != nil || fs.NArg() != 0 || *cidr == "" || *label == "" {
				return adminCommand{}, errUsage
			}
			cmd.cidr, cmd.label = *cidr, *label
		default:
			return adminCommand{}, errUsage
		}
	case "auto-unseal":
		if len(args) != 2 {
			return adminCommand{}, errUsage
		}
		cmd.sub = args[1]
		switch cmd.sub {
		case "show", "verify", "disable":
		default:
			return adminCommand{}, errUsage
		}
	case "agent-release":
		version := fs.String("version", "", "")
		dir := fs.String("dir", "", "")
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 || *version == "" || *dir == "" {
			return adminCommand{}, errUsage
		}
		cmd.version, cmd.dir = *version, *dir
	case "agent-rollout":
		fs.Func("version", "", onceFlag(&cmd.version))
		fs.Func("waves", "", func(v string) (err error) { cmd.rollout.Waves, err = parseWaves(v); return err })
		fs.Func("min-wave-minutes", "", intFlag(&cmd.rollout.MinWaveMinutes))
		fs.Func("failure-threshold-percent", "", intFlag(&cmd.rollout.FailureThresholdPercent))
		fs.Func("failure-threshold-min", "", intFlag(&cmd.rollout.FailureThresholdMin))
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 || cmd.version == "" {
			return adminCommand{}, errUsage
		}
	case "agent-rollout-halt", "agent-rollout-resume":
		fs.Func("version", "", onceFlag(&cmd.version))
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 || cmd.version == "" {
			return adminCommand{}, errUsage
		}
	case "upgrade-check":
		fs.Func("target-version", "", onceFlag(&cmd.version))
		fs.BoolVar(&cmd.json, "json", false, "")
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 || cmd.version == "" {
			return adminCommand{}, errUsage
		}
	case "enrolment-link":
		fs.Func("username", "", onceFlag(&cmd.user))
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 || strings.TrimSpace(cmd.user) == "" {
			return adminCommand{}, errUsage
		}
	case "four-eyes":
		if len(args) < 2 || args[1] != "disable" {
			return adminCommand{}, errUsage
		}
		cmd.sub = args[1]
		fs.Func("org", "", onceFlag(&cmd.org))
		fs.Func("reason", "", onceFlag(&cmd.reason))
		if fs.Parse(args[2:]) != nil || fs.NArg() != 0 || cmd.org == "" || strings.TrimSpace(cmd.reason) == "" {
			return adminCommand{}, errUsage
		}
	default:
		return adminCommand{}, errUsage
	}
	return cmd, nil
}

// Bounds of record-bundle-prune: far above any bucket, so a larger value is a typo.
const (
	minPruneKeep  = 2
	maxPruneKeep  = 1000
	maxPruneCount = 1_000_000_000
)

// parseBundlePrune parses record-bundle-prune: either --check alone, or all six counts, each given exactly once.
func parseBundlePrune(cmd *adminCommand, args []string) error {
	fs := flag.NewFlagSet("admin record-bundle-prune", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.BoolVar(&cmd.check, "check", false, "")
	var keep, listed, devices, selected, deleted, failed int64
	seen := map[string]bool{}
	count := func(name string, dst *int64) {
		fs.Func(name, "", func(v string) error {
			if seen[name] {
				return errors.New("flag given twice")
			}
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n < 0 || n > maxPruneCount {
				return errors.New("count out of range")
			}
			seen[name], *dst = true, n
			return nil
		})
	}
	count("keep", &keep)
	count("listed", &listed)
	count("devices", &devices)
	count("selected", &selected)
	count("deleted", &deleted)
	count("failed", &failed)
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return errUsage
	}
	if cmd.check {
		if len(seen) != 0 {
			return errUsage
		}
		return nil
	}
	if len(seen) != 6 || keep < minPruneKeep || keep > maxPruneKeep || selected > listed || deleted+failed > selected {
		return errUsage
	}
	cmd.prune = app.BundlePrune{Keep: keep, Listed: listed, Devices: devices, Selected: selected, Deleted: deleted, Failed: failed}
	return nil
}

// runAdmin runs a restore command with the worker's configuration (plan M6c decisions 20–22): in the Compose stack as
// docker compose … run --rm --no-deps paddock-worker admin <command>. It prints one line on stdout.
func runAdmin(ctx context.Context, l *config.Loader, args []string) error {
	if len(args) > 0 && args[0] == "backup-targets" {
		return runBackupTargets(ctx, l, args[1:], os.Stdout)
	}
	cmd, err := parseAdmin(args)
	if err != nil {
		return err
	}
	switch cmd.name {
	case "agent-release":
		return runAgentRelease(ctx, l, cmd, os.Stdout)
	case "agent-rollout", "agent-rollout-halt", "agent-rollout-resume":
		return runAgentRollout(ctx, l, cmd, os.Stdout)
	}
	dsn := l.SecretFile("PADDOCK_DB_WORKER_URL_FILE")
	platformDSN := l.SecretFile("PADDOCK_DB_PLATFORM_URL_FILE")
	var vkCfg config.Valkey
	if cmd.name == "rebuild-cache" || cmd.name == "allowlist" || cmd.name == "end-sessions" || cmd.name == "upgrade-check" {
		vkCfg = config.LoadValkey(l)
	}
	var baoAddr string
	if cmd.name == "upgrade-check" {
		baoAddr = config.LoadOpenBaoAddr(l)
	}
	// End all sessions also ends the portal users' Authentik sessions (plan M8f decision 18).
	var akCfg config.Authentik
	if cmd.name == "end-sessions" || cmd.name == "enrolment-link" {
		akCfg = config.LoadAuthentik(l)
	}
	if err := l.Err(); err != nil {
		return err
	}
	pool, err := db.NewOrgPool(ctx, dsn, db.Options{ApplicationName: "paddock-admin", MaxConns: 2})
	if err != nil {
		return err
	}
	defer pool.Close()
	platformPool, err := db.NewPlatformPool(ctx, platformDSN, db.Options{ApplicationName: "paddock-admin-platform", MaxConns: 2})
	if err != nil {
		return err
	}
	defer platformPool.Close()
	correlation := "admin-" + uuid.NewString()
	admin := app.NewAdmin(app.NewActionRunner(pool, platformPool, func(context.Context) string { return correlation }), pool)

	switch cmd.name {
	case "bump-bundle-seq":
		n, err := admin.BumpBundleSeq(ctx, cmd.by)
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stdout, "bumped bundle_seq of %d devices by %d\n", n, cmd.by)
	case "raise-bundle-seq":
		n, err := admin.RaiseBundleSeq(ctx, cmd.atLeast)
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stdout, "raised bundle_seq of %d devices to at least %d\n", n, cmd.atLeast)
	case "record-bundle-prune":
		if cmd.check {
			return platformPool.Ping(ctx)
		}
		// A run with failed keys is recorded as a failure event: the command succeeds, so the host script can tell a
		// recorded failure from a record that could not be written (which exits 1).
		if err := admin.RecordBundlePrune(ctx, cmd.prune); err != nil && !errors.Is(err, app.ErrBundlePruneIncomplete) {
			return err
		}
		fmt.Fprintf(os.Stdout, "recorded the prune of %d bundle versions\n", cmd.prune.Deleted)
	case "recompile":
		n, err := admin.RecompileAll(ctx)
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stdout, "recompile requested for %d organizations\n", n)
	case "rebuild-cache":
		vk, err := valkey.New(valkey.Config{Addr: vkCfg.Addr, Username: vkCfg.Username, Password: vkCfg.Password})
		if err != nil {
			return err
		}
		defer vk.Close()
		sync := worker.NewCacheSync(pool, devicecache.New(vk))
		n, err := admin.RebuildCache(ctx, sync.ReconcileAll)
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stdout, "cache rebuilt for %d organizations\n", n)
	case "allowlist":
		return runAllowlist(ctx, cmd, admin.Runner(), platformPool, vkCfg)
	case "security-review":
		reviews, err := admin.SecurityReviewAll(ctx)
		for _, r := range reviews {
			fmt.Fprintf(os.Stdout, "%s: root_grants=%d sensitive_files=%d denied_files=%d\n", r.Slug, r.Counts.RootGrants,
				r.Counts.SensitiveFiles, r.Counts.DeniedFiles)
		}
		return err
	case "end-sessions":
		vk, err := valkey.New(valkey.Config{Addr: vkCfg.Addr, Username: vkCfg.Username, Password: vkCfg.Password})
		if err != nil {
			return err
		}
		defer vk.Close()
		ak := authentik.New(akCfg.URL, akCfg.Token)
		gen, err := app.NewSessions(admin.Runner(), sessions.NewStore(vk), app.NewPortalUsers(platformPool, ak), ak).EndAllCLI(ctx)
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stdout, "every portal session ended (generation %d)\n", gen)
	case "auto-unseal":
		return runAutoUnsealCLI(ctx, cmd.sub, app.NewAutoUnseal(admin.Runner(), platformPool, nil), os.Stdout)
	case "upgrade-check":
		return runUpgradeCheck(ctx, cmd, pool, platformPool, vkCfg, baoAddr, os.Stdout)
	case "enrolment-link":
		ak := authentik.New(akCfg.URL, akCfg.Token)
		links := app.NewPlatformEnrolmentLinks(admin.Runner(), platformPool, ak, ak)
		return runEnrolmentLink(ctx, links, cmd.user, os.Stdout)
	case "four-eyes":
		return runFourEyesDisable(ctx, app.NewApprovals(admin.Runner(), pool, platformPool, nil), cmd, os.Stdout)
	}
	return nil
}

// fourEyesDisabler is app.Approvals.
type fourEyesDisabler interface {
	DisableByPlatform(ctx context.Context, slug, reason string) error
}

// runFourEyesDisable is paddock-server admin four-eyes disable (plan M21 decision 26): it switches four-eyes approval
// off for an organization that lost its second administrator and records
// organization.four_eyes_disabled_by_platform in the organization's log.
func runFourEyesDisable(ctx context.Context, approvals fourEyesDisabler, cmd adminCommand, out io.Writer) error {
	if err := approvals.DisableByPlatform(ctx, cmd.org, strings.TrimSpace(cmd.reason)); err != nil {
		return err
	}
	_, err := fmt.Fprintf(out, "four-eyes approval is off for %s\n", cmd.org)
	return err
}

// enrolmentLinkCreator is app.PlatformEnrolmentLinks.
type enrolmentLinkCreator interface {
	CreateCLI(ctx context.Context, username string) (app.EnrolmentLink, error)
}

// runEnrolmentLink is paddock-server admin enrolment-link (ADR 0053 decision 1, plan M12h-2 amendment f addendum b):
// it prints the one-time sign-in setup link of a platform administrator or of an organization account with a portal
// role once, on stdout only; the link is never logged or audited. Creating it ended every older link of the account
// (plan M12h-2 amendment f). For an account connected to an upstream source it says why the link sets up only the
// passkey.
func runEnrolmentLink(ctx context.Context, links enrolmentLinkCreator, username string, out io.Writer) error {
	l, err := links.CreateCLI(ctx, username)
	if err != nil {
		return err
	}
	username = strings.TrimSpace(username)
	if l.PasskeyOnly {
		if _, err := fmt.Fprintf(out, "%s signs in with the password of its upstream identity source: the link sets up only the passkey\n",
			username); err != nil {
			return err
		}
	}
	_, err = fmt.Fprintf(out, "sign-in setup link for %s (valid until %s, usable once; every older link of the account no longer works):\n%s\n", username,
		l.ExpiresAt.UTC().Format(time.RFC3339), l.Link)
	return err
}

// errUpgradeCheckFailed ends admin upgrade-check with exit code 1 after the report is printed.
var errUpgradeCheckFailed = errors.New("the upgrade check failed")

// runUpgradeCheck is paddock-server admin upgrade-check (plan M16 decision 4): the read-only report before an
// upgrade, run by the target release's binary against the running installation. Valkey and OpenBao are optional:
// without them the sessions and seal state read n/a.
func runUpgradeCheck(ctx context.Context, cmd adminCommand, pool *db.OrgPool, platformPool *db.PlatformPool, vkCfg config.Valkey,
	baoAddr string, out io.Writer) error {
	latest, err := migrate.LatestPaddock()
	if err != nil {
		return err
	}
	var sessionCounter app.UpgradeSessionCounter
	if vk, err := valkey.New(valkey.Config{Addr: vkCfg.Addr, Username: vkCfg.Username, Password: vkCfg.Password}); err == nil {
		defer vk.Close()
		sessionCounter = sessions.NewStore(vk)
	}
	var seal app.UpgradeSealStatus
	if c, err := bao.New(baoAddr, "", ""); err == nil {
		seal = c
	}
	report, err := app.NewUpgradeCheck(pool, platformPool, seal, sessionCounter, latest).ReportCLI(ctx, cmd.version)
	if errors.Is(err, app.ErrUnknownTargetVersion) {
		fmt.Fprintf(os.Stderr, "unknown --target-version %s; this release knows %s\n", cmd.version, strings.Join(buildinfo.ReleaseSequence(), ", "))
		return errUsage
	}
	if err != nil {
		return err
	}
	if err := writeUpgradeCheck(out, report, cmd.json); err != nil {
		return err
	}
	if report.Failed() {
		return errUpgradeCheckFailed
	}
	return nil
}

func writeUpgradeCheck(out io.Writer, r app.UpgradeCheckReport, asJSON bool) error {
	if asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(adminhttp.UpgradeCheckDocument(r))
	}
	fmt.Fprintf(out, "upgrade check for %s (agent window: %s)\n", r.TargetVersion, strings.Join(r.Window, ", "))
	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	for _, it := range r.Items {
		fmt.Fprintf(w, "%s\t%s\t%s\n", it.Status, it.Name, it.Detail)
	}
	return w.Flush()
}

// errAutoUnsealNotEnabled ends admin auto-unseal verify with exit code 1 after the message is printed.
var errAutoUnsealNotEnabled = errors.New("automatic unseal is not enabled")

// autoUnsealCLI is the part of app.AutoUnseal the host commands use.
type autoUnsealCLI interface {
	Load(ctx context.Context) (autounseal.Setting, error)
	DisableCLI(ctx context.Context) (autounseal.Setting, error)
}

// runAutoUnsealCLI is paddock-server admin auto-unseal show|verify|disable (plan M8u decision 8). There is no enable:
// enabling is a platform administrator's acknowledgement in the portal. The row holds no share, so nothing printed
// here can be one.
func runAutoUnsealCLI(ctx context.Context, sub string, uc autoUnsealCLI, out io.Writer) error {
	switch sub {
	case "verify":
		s, err := uc.Load(ctx)
		if err != nil {
			return err
		}
		if s.State != autounseal.StateEnabled {
			fmt.Fprintln(out, "automatic unseal is not enabled: a platform administrator enables it in the portal first (Platform → OpenBao)")
			return errAutoUnsealNotEnabled
		}
		fmt.Fprintf(out, "automatic unseal acknowledged by %s on %s (disclaimer %s)\n", s.AcknowledgedBy,
			s.AcknowledgedAt.UTC().Format(time.RFC3339), s.DisclaimerVersion)
	case "show":
		s, err := uc.Load(ctx)
		if err != nil {
			return err
		}
		writeAutoUnseal(out, s)
	case "disable":
		s, err := uc.DisableCLI(ctx)
		if err != nil {
			return err
		}
		fmt.Fprintln(out, "automatic unseal disabled in the platform setting; run ./paddock auto-unseal disable to remove the shares from the host")
		writeAutoUnseal(out, s)
	}
	return nil
}

func writeAutoUnseal(out io.Writer, s autounseal.Setting) {
	ts := func(t time.Time) string {
		if t.IsZero() {
			return "-"
		}
		return t.UTC().Format(time.RFC3339)
	}
	str := func(v string) string {
		if v == "" {
			return "-"
		}
		return v
	}
	r := s.Report
	for _, kv := range [][2]string{
		{"state", string(s.State)},
		{"disclaimer_version", str(s.DisclaimerVersion)},
		{"current_disclaimer_version", autounseal.DisclaimerVersion},
		{"acknowledgement", str(s.Acknowledgement)},
		{"acknowledged_by", str(s.AcknowledgedBy)},
		{"acknowledged_by_subject", str(s.AcknowledgedBySubject)},
		{"acknowledged_at", ts(s.AcknowledgedAt)},
		{"disabled_by", str(s.DisabledBy)},
		{"disabled_at", ts(s.DisabledAt)},
		{"unsealer_seen_at", ts(r.SeenAt)},
		{"unsealer_running", strconv.FormatBool(r.UnsealerRunning(time.Now()))},
		{"unsealer_shares_present", strconv.FormatBool(r.SharesPresent)},
		{"unseal_count", strconv.FormatInt(r.UnsealCount, 10)},
		{"last_unseal_at", ts(r.LastUnsealAt)},
		{"failure_count", strconv.FormatInt(r.FailureCount, 10)},
		{"last_failure_at", ts(r.LastFailureAt)},
		{"last_failure_reason", str(r.LastFailureReason)},
	} {
		fmt.Fprintf(out, "%s: %s\n", kv[0], kv[1])
	}
}

// runAllowlist is the break-glass of the IP allow list (plan M7a decision 21): show, disable and add run with a system
// principal, without step-up or consequence check, and are audited. The api replicas follow a change through the
// version in Valkey; when Valkey is unreachable they reload within 60 s anyway.
func runAllowlist(ctx context.Context, cmd adminCommand, runner *app.ActionRunner, platformPool *db.PlatformPool, vkCfg config.Valkey) error {
	var version app.Version
	vk, err := valkey.New(valkey.Config{Addr: vkCfg.Addr, Username: vkCfg.Username, Password: vkCfg.Password})
	if err == nil {
		defer vk.Close()
		version = allowlistcache.NewVersion(vk)
	}
	list := app.NewIPAllowlist(runner, platformPool, version)
	note := func() {
		if version == nil {
			fmt.Fprintln(os.Stdout, "note: api replicas reload within 60 s")
			return
		}
		if _, err := version.Get(ctx); err != nil {
			fmt.Fprintln(os.Stdout, "note: api replicas reload within 60 s")
		}
	}
	switch cmd.sub {
	case "show":
		entries, err := list.Entries(ctx)
		if err != nil {
			return err
		}
		if len(entries) == 0 {
			fmt.Fprintln(os.Stdout, "ip allowlist: off (no entries)")
			return nil
		}
		for _, e := range entries {
			fmt.Fprintf(os.Stdout, "%s\t%s\t%s\t%s\n", e.CIDR, e.Label, e.CreatedBy, e.CreatedAt.UTC().Format(time.RFC3339))
		}
	case "disable":
		removed, err := list.DisableAll(ctx)
		if err != nil {
			return err
		}
		if len(removed) == 0 {
			fmt.Fprintln(os.Stdout, "ip allowlist: already off")
			return nil
		}
		fmt.Fprintf(os.Stdout, "ip allowlist disabled: %d entries removed\n", len(removed))
		note()
	case "add":
		item, err := list.AddBreakGlass(ctx, cmd.cidr, cmd.label)
		if errors.Is(err, problem.AlreadyExists) {
			return fmt.Errorf("ip allowlist: %s already exists", cmd.cidr)
		}
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stdout, "ip allowlist: added %s\n", item.CIDR)
		note()
	}
	return nil
}
