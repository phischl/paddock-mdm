// Command paddock-server is the single Paddock server binary. Roles are selected by subcommand.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	// The zone database in the binary: the api checks maintenance window timezones with time.LoadLocation (plan M13c
	// decision 5), and the runtime image need not carry tzdata.
	_ "time/tzdata"

	"github.com/phischl/paddock-mdm/server/internal/buildinfo"
	"github.com/phischl/paddock-mdm/server/internal/config"
	"github.com/phischl/paddock-mdm/server/internal/platform/migrate"
	"github.com/phischl/paddock-mdm/server/internal/platform/ops"
)

const usage = `usage: paddock-server <command> [arguments] [+ <command> [arguments] ...]

commands:
  serve api|gateway|worker|compiler|outbox-relay|audit-writer|escrow-reader|revocation-issuer|unsealer|notifier|backup
  migrate paddock|audit
  migrate --version          (prints the newest embedded migration of each database: paddock <n>, audit <n>)
  provision rabbitmq
  audit seal [--day YYYY-MM-DD]
  audit verify --org <id> --from YYYY-MM-DD --to YYYY-MM-DD   (recorded as a verification run; prints run <id>)
  audit keys                 (prints the audit-chain key fingerprints: audit-chain v<N> <sha256>)
  audit purge [--dry-run]   (drops expired audit index partitions; prints DROP/KEEP lines)
  audit deletions --since <RFC3339>   (prints occurred_at, organization_id, slug of every organization.deleted, read from WORM)
  osv import <file>
  admin bump-bundle-seq --by N
  admin raise-bundle-seq --at-least N
  admin record-bundle-prune --keep K --listed M --devices D --selected N --deleted X --failed F | --check
  admin recompile --all
  admin rebuild-cache
  admin security-review
  admin end-sessions
  admin allowlist show|disable
  admin allowlist add --cidr <cidr> --label <label>
  admin auto-unseal show|verify|disable
  admin agent-release --version <x.y.z> --dir <dir>
  admin agent-rollout --version <x.y.z> [--waves 1,10,50,100] [--min-wave-minutes N]
        [--failure-threshold-percent P] [--failure-threshold-min M]
  admin agent-rollout-halt --version <x.y.z>
  admin agent-rollout-resume --version <x.y.z>
  admin upgrade-check --target-version <x.y.z> [--json]
  admin enrolment-link --username <name>   (prints the one-time sign-in setup link of a platform administrator or of an organization account with a portal role; a new link ends every older one)
  admin four-eyes disable --org <slug> --reason <text>   (switches four-eyes approval off for an organization that lost its second administrator)
  admin backup-targets render [--local-root <dir>]   (for ./paddock backup-target apply; prints share passwords)
  admin backup-targets revisions
  admin backup-targets purge <id>...
  backup now [--kind postgres|authentik|openbao|fleet|escrow]... [--label <text>] [--wait]
  backup status
  backup plan <id>           (prints the restore plan as JSON; exit 1 unless it is approved and unexpired)
  backup restore-report --outcome running|completed|failed --operator <name> --source set|repo|target
        --components a,b [--plan <id>] [--at <RFC 3339>] [--component <step> --detail <text>]
        [--escrow-skipped-destroyed <count>]
  backup decrypt <in> <out|->
  backup mark-mount <id> <revision>...
  backup resolve-local [--root <dir>] <path>...
  backup manifest <set dir> [--at <RFC 3339 time>]
  backup fetch-set --dir <set dir>|--target <name|id>|--target-file - [--path <prefix>] [--no-clobber] <dest dir>
  backup restore-repo --dir <set dir>|--target <name|id>|--target-file - | --check
  backup restore-escrow <set dir>
  backup target-export <name|id>   (prints the S3 target with its credentials; ./paddock backup-target export)
  prod-check [--host controlplane|audit|lab] [--compose-files a,b] [--dev-release-key FILE]... [--online]
        [--backup-revisions-file <list> --backup-revisions-db <list>]
        [--docker-networks [--docker-network <name>=<subnet>[,<subnet>...]]...]
        [--containers <docker inspect file> [--hardening-exceptions FILE]] < config.json
  check-containers [--exceptions FILE] < inspect.json   (the online container matrix of prod-check)
  check-broker [--definitions FILE] < permissions.json   (the RabbitMQ permissions against the definitions)
  healthcheck
  version

The audit writer also verifies every organization's last 7 sealed days nightly at 00:45 UTC.
Commands separated by a lone "+" run one after another; the first failure stops the chain.
`

// errUsage marks invalid command lines (exit code 2).
var errUsage = errors.New("usage")

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, usage)
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	for _, cmd := range splitChain(args) {
		if code := runOne(ctx, cmd); code != 0 {
			return code
		}
	}
	return 0
}

func splitChain(args []string) [][]string {
	var cmds [][]string
	cur := []string{}
	for _, a := range args {
		if a == "+" {
			cmds = append(cmds, cur)
			cur = []string{}
			continue
		}
		cur = append(cur, a)
	}
	return append(cmds, cur)
}

func runOne(ctx context.Context, args []string) int {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, usage)
		return 2
	}
	l := config.NewLoader()
	common := config.LoadCommon(l)
	setupLogging(common.LogLevel)

	var err error
	switch args[0] {
	case "migrate":
		err = runMigrate(ctx, l, args[1:])
	case "healthcheck":
		err = runHealthcheck(ctx, common)
	case "version":
		if len(args) != 1 {
			err = errUsage
			break
		}
		fmt.Fprintln(os.Stdout, buildinfo.Version)
	case "serve":
		err = runServe(ctx, l, common, args[1:])
	case "audit":
		err = runAudit(ctx, l, common, args[1:])
	case "osv":
		err = runOSV(ctx, l, args[1:])
	case "backup":
		err = runBackup(ctx, l, args[1:])
	case "prod-check":
		err = runProdCheck(ctx, args[1:], os.Stdin, os.Stdout)
	case "check-containers":
		err = runCheckContainers(args[1:], os.Stdin, os.Stdout)
	case "check-broker":
		err = runCheckBroker(args[1:], os.Stdin, os.Stdout)
	case "admin":
		err = runAdmin(ctx, l, args[1:])
	case "provision":
		if len(args) != 2 || args[1] != "rabbitmq" {
			err = errUsage
			break
		}
		err = provisionRabbitMQ(ctx, l)
	default:
		err = errUsage
	}
	return exitCode(err)
}

func runServe(ctx context.Context, l *config.Loader, common config.Common, args []string) error {
	if len(args) != 1 {
		return errUsage
	}
	switch args[0] {
	case "outbox-relay":
		return serveOutboxRelay(ctx, l, common)
	case "audit-writer":
		return serveAuditWriter(ctx, l, common)
	case "api":
		return serveAPI(ctx, l, common)
	case "worker":
		return serveWorker(ctx, l, common)
	case "gateway":
		return serveGateway(ctx, l, common)
	case "compiler":
		return serveCompiler(ctx, l, common)
	case "escrow-reader":
		return serveEscrowReader(ctx, l, common)
	case "revocation-issuer":
		return serveRevocationIssuer(ctx, l, common)
	case "unsealer":
		return serveUnsealer(ctx, l, common)
	case "notifier":
		return serveNotifier(ctx, l, common)
	case "backup":
		return serveBackup(ctx, l, common)
	default:
		return errUsage
	}
}

func exitCode(err error) int {
	var missing *config.MissingError
	switch {
	case err == nil:
		return 0
	case errors.Is(err, errUsage):
		fmt.Fprint(os.Stderr, usage)
		return 2
	case errors.Is(err, errProdCheckFailed), errors.Is(err, errAutoUnsealNotEnabled), errors.Is(err, errUpgradeCheckFailed):
		return 1
	case errors.As(err, &missing):
		slog.Error("configuration incomplete", "missing", missing.Names)
		return 2
	default:
		slog.Error("command failed", "error", err)
		return 1
	}
}

func setupLogging(level string) {
	var lvl slog.Level
	if err := lvl.UnmarshalText([]byte(level)); err != nil {
		lvl = slog.LevelInfo
	}
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: lvl})))
}

func runMigrate(ctx context.Context, l *config.Loader, args []string) error {
	if len(args) != 1 {
		return errUsage
	}
	switch args[0] {
	case "--version":
		return printSchemaVersions(os.Stdout)
	case "paddock":
		dsn := l.SecretFile("PADDOCK_DB_OWNER_URL_FILE")
		if err := l.Err(); err != nil {
			return err
		}
		return migrate.Paddock(ctx, dsn)
	case "audit":
		dsn := l.SecretFile("PADDOCK_AUDIT_DB_OWNER_URL_FILE")
		if err := l.Err(); err != nil {
			return err
		}
		return migrate.Audit(ctx, dsn)
	default:
		return errUsage
	}
}

// printSchemaVersions prints the newest embedded migration of each database, the schema this binary brings: a restore
// refuses a backup set whose schema is newer (plan M15 decision 23).
func printSchemaVersions(out io.Writer) error {
	paddock, err := migrate.LatestPaddock()
	if err != nil {
		return err
	}
	audit, err := migrate.LatestAudit()
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "paddock %d\naudit %d\n", paddock, audit)
	return err
}

// runHealthcheck is the container health check: GET /readyz on the ops listener. A host name resolves to the same
// local address ops.Serve binds, so a scaled replica checks itself and not a peer behind the shared alias.
func runHealthcheck(ctx context.Context, common config.Common) error {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	addr := common.OpsAddr
	if strings.HasPrefix(addr, ":") {
		addr = "127.0.0.1" + addr
	} else {
		local, err := ops.ListenAddr(ctx, addr)
		if err != nil {
			return err
		}
		addr = local
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/readyz", nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		// The body names the reason (for example a sealed OpenBao); Docker shows it as the health check output.
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 200))
		if reason := strings.TrimSpace(string(body)); reason != "" {
			return fmt.Errorf("readyz: %s: %s", resp.Status, reason)
		}
		return fmt.Errorf("readyz: %s", resp.Status)
	}
	return nil
}
