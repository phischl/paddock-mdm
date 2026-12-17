// Package compiler is the compiler role: it consumes state changes, renders the desired state of every affected
// active device, and publishes a new signed bundle when the content changed (architecture §7.1, plan M2a
// decision 13). Bundles are recomputed on change, never per request.
package compiler

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"github.com/phischl/paddock-mdm/pkg/bundle"
	"github.com/phischl/paddock-mdm/pkg/dsse"
	"github.com/phischl/paddock-mdm/pkg/escrow"
	"github.com/phischl/paddock-mdm/server/internal/adapters/postgres/pgstore"
	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/buildinfo"
	"github.com/phischl/paddock-mdm/server/internal/bundlesign"
	"github.com/phischl/paddock-mdm/server/internal/commandsign"
	"github.com/phischl/paddock-mdm/server/internal/devicecache"
	"github.com/phischl/paddock-mdm/server/internal/domain/audit"
	"github.com/phischl/paddock-mdm/server/internal/domain/device"
	"github.com/phischl/paddock-mdm/server/internal/domain/managedconfig"
	"github.com/phischl/paddock-mdm/server/internal/domain/statechange"
	"github.com/phischl/paddock-mdm/server/internal/platform/bao"
	"github.com/phischl/paddock-mdm/server/internal/platform/db"
	"github.com/phischl/paddock-mdm/server/internal/platform/objectstore"
	"github.com/phischl/paddock-mdm/server/internal/principal"
	"github.com/phischl/paddock-mdm/server/internal/problem"
	"github.com/phischl/paddock-mdm/server/internal/revocationsign"
)

var (
	metricBundles = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "paddock_compiler_bundles_total", Help: "Compiled devices by result (new, unchanged, forced, failed, conflict, too_large).",
	}, []string{"result"})
	metricLatency = promauto.NewHistogram(prometheus.HistogramOpts{
		Name: "paddock_compiler_latency_seconds", Help: "Time from the oldest state change of a batch to its published bundles.",
		Buckets: prometheus.ExponentialBuckets(0.25, 2, 10),
	})
)

// CheckinIntervalS is the check-in interval written into every bundle.
const CheckinIntervalS = 300

// MaxEnvelopeBytes is the largest bundle envelope the compiler publishes (plan M22 decision 66): 4 MiB below the
// agent's 16 MiB maxBundle, for what a rendered payload does not show (a second signature in a key rotation, future
// envelope fields, the agent's memory peak).
const MaxEnvelopeBytes = 12 << 20

// envelopeOverhead bounds what dsse.Envelope.Encode adds to the base64 payload: payloadType, key ID and one signature.
const envelopeOverhead = 1024

// Signer signs with a Transit key (bao.Client).
type Signer interface {
	SignBatch(ctx context.Context, key string, messages [][]byte) ([]bao.RawSignature, error)
}

// Store uploads and deletes bundle objects (objectstore.Store).
type Store interface {
	Put(ctx context.Context, key, contentType, cacheControl string, body []byte) error
	// Size tells whether an object exists; the compiler only checks content-addressed catalog icons with it.
	Size(ctx context.Context, key string) (size int64, found bool, err error)
	// DeleteObjects deletes the objects of superseded bundle versions in one request (plan M17 amendment w point 5).
	DeleteObjects(ctx context.Context, keys []string) (failed map[string]string, err error)
}

// Config is the configuration of the schema v2 content (plan M3a decisions 15 and 16).
type Config struct {
	// AuthentikURL is the public base URL of Authentik (issuer of the device login providers).
	AuthentikURL string
	// HimmelblauVersion is the Himmelblau release devices install (login.himmelblau.package_version).
	HimmelblauVersion string
	// Sudoers checks every rendered sudo entry before signing.
	Sudoers SudoersValidator
	// Runner records device.bundle_render_failed.
	Runner *app.ActionRunner
	// Keys reads the public keys of command-signing and escrow-wrap for the keys object of v2 bundles (plan M4a
	// decision 5) and of revocation-signing for their revocation section (plan M4c decision 3).
	Keys KeyReader
	// RevocationEnabled is PADDOCK_REVOCATION_ENABLED, the revocation.enabled of v2 bundles (plan M4c decision 1).
	RevocationEnabled bool
	// TicketInterval replaces timeticket.Interval (development stacks issue tickets more often, so a dead man's switch
	// period of minutes in development agents is never reached while the stack is up).
	TicketInterval time.Duration
	// FleetURL (https://fleet.<domain>) and FleetEnrollSecret enroll fleetd (inventory.fleet_url and
	// inventory.enroll_secret of v2 bundles, plan M5a decision 4); empty: no inventory section.
	FleetURL, FleetEnrollSecret string
	// Credentials decrypts the read credential of an organization's Paddock repository (Transit key
	// software-repo-credential, plan M13c decision 15); nil leaves the Paddock source out of every bundle.
	Credentials CredentialDecrypter
	// TicketLadder is the grid and keyring of pre-signed time tickets (ADR 0065); zero grid means production, nil
	// keyring means no ladder is written.
	TicketLadder devicecache.TicketLadder
	// MaxEnvelopeBytes replaces MaxEnvelopeBytes when positive; only tests set it (plan M22 decision 66: never an
	// environment variable).
	MaxEnvelopeBytes int
	// Secrets decrypts configuration secrets (Transit key config-secrets, plan M22 decision 19) to seal them to each
	// device's key; nil fails every compile of a device whose resources name a secret not in its sealing cache.
	Secrets CredentialDecrypter
}

// CredentialDecrypter decrypts a ciphertext of a derived Transit key for an organization and field (bao.Client).
type CredentialDecrypter interface {
	DecryptContext(ctx context.Context, key string, org uuid.UUID, field bao.ContextField, ciphertext string) ([]byte, error)
}

// KeyReader reads public keys of Transit keys (bao.Client).
type KeyReader interface {
	commandsign.PublicKeyReader
	LatestPublicKeyPEM(ctx context.Context, key string) (int, string, error)
}

// Compiler renders, signs and uploads bundles.
type Compiler struct {
	pool   *db.OrgPool
	signer Signer
	store  Store
	cache  *devicecache.Cache
	cfg    Config
	now    func() time.Time
	// keysDigest is the digest of the keys object and the revocation section the last complete reconcile saw (owned
	// by RunReconcile).
	keysDigest [32]byte
	// recompileDue are the organizations whose org-scope recompile for the current keysDigest has not succeeded yet
	// (owned by RunReconcile).
	recompileDue map[uuid.UUID]bool
	// handedOverMu guards handedOver: the dirty organizations of consumer sessions that ended (a reconnect, a broker
	// restart, a handover to another consumer). Their state changes were acknowledged, so the next reconcile round
	// recompiles them (decisions-alpha13 §M24, PDK-1186 review 4).
	handedOverMu sync.Mutex
	handedOver   map[uuid.UUID]bool
	// iconsMu guards iconsStored, the object keys of the catalog icons this process knows are in the bucket.
	iconsMu     sync.Mutex
	iconsStored map[string]bool
	// approvalAgent is the constant approvalAgent; tests of the approval flow set the gate it will have once PDK-811
	// ships.
	approvalAgent string
	// writeBatch is writeBatchSize; tests lower it to cross batch boundaries with few devices.
	writeBatch int
	// afterRead runs between a compile's snapshot read and its render; tests use it to change a device concurrently.
	afterRead func()
	// pruneBatch, prunePages, pruneBudget and pruneLimit are objectstore.PurgeBatch, PrunePagesPerOrg,
	// PruneRoundBudget and PruneRoundLimit; tests lower them to cross page and round boundaries with few versions.
	pruneBatch, prunePages  int
	pruneBudget, pruneLimit time.Duration
	// pruneClock is the stopwatch of a prune round (elapsed and page times), separate from now, the clock of due times,
	// so tests can advance a round's time alone.
	pruneClock func() time.Time
	// pruneLast is the organization the previous prune round ended with (owned by Prune).
	pruneLast uuid.UUID
	// ladderBudget is devicecache.MaxRungsPerRound; tests lower it to reach the budget with few organizations.
	ladderBudget int
	// ladderRecheck re-reads whether an organization is laddered after its ladder was written (plan M4c.2 decision
	// 6 step 6); tests replace it to make the re-read fail.
	ladderRecheck func(ctx context.Context, org uuid.UUID) (laddered bool, err error)
	// secretUses names the configuration secrets of a rendered bundle (bundleSecretUses); tests replace it to reference
	// secrets before a section does.
	secretUses func(device uuid.UUID, b *bundle.Bundle, shadowedWiFi map[string][]string) []secretUse
}

// New creates a compiler.
func New(pool *db.OrgPool, signer Signer, store Store, cache *devicecache.Cache, cfg Config) *Compiler {
	cfg.AuthentikURL = strings.TrimRight(cfg.AuthentikURL, "/")
	if cfg.TicketLadder.Grid <= 0 {
		cfg.TicketLadder = devicecache.LadderFor(false, cfg.TicketLadder.Keyring)
	}
	if cfg.MaxEnvelopeBytes <= 0 {
		cfg.MaxEnvelopeBytes = MaxEnvelopeBytes
	}
	c := &Compiler{pool: pool, signer: signer, store: store, cache: cache, cfg: cfg, now: time.Now, iconsStored: map[string]bool{},
		approvalAgent: approvalAgent, writeBatch: writeBatchSize,
		pruneBatch: objectstore.PurgeBatch, prunePages: PrunePagesPerOrg, pruneBudget: PruneRoundBudget,
		pruneLimit: PruneRoundLimit, pruneClock: time.Now, ladderBudget: devicecache.MaxRungsPerRound,
		secretUses: bundleSecretUses}
	c.ladderRecheck = func(ctx context.Context, org uuid.UUID) (bool, error) {
		laddered, _, err := c.ladderSettings(systemContext(ctx, org))
		return laddered, err
	}
	return c
}

// ObjectKey is the object of a bundle version (architecture §7.1).
func ObjectKey(org, dev uuid.UUID, version int64) string {
	return fmt.Sprintf("org/%s/devices/%s/bundles/%d.dsse", org, dev, version)
}

// IconObjectKey is the content-addressed key of a catalog icon in the bundles bucket, below its organization's prefix
// (architect decision A10-14); sha256 is the icon's hex SHA-256.
func IconObjectKey(org uuid.UUID, sha256 string) string {
	return fmt.Sprintf("org/%s/icons/%s.png", org, sha256)
}

// Compile recompiles the active devices in the scopes of events, organization by organization. A failing
// organization does not stop the others; the error joins every organization's failure.
func (c *Compiler) Compile(ctx context.Context, events []statechange.Event) error {
	var errs []error
	for _, f := range c.compileEach(ctx, events) {
		errs = append(errs, f.err)
	}
	return errors.Join(errs...)
}

// orgFailure is the failed compile of one organization.
type orgFailure struct {
	org uuid.UUID
	err error
}

// compileEach compiles the organizations of events in the order they first appear and returns the failed ones, so a
// failure of one organization (OpenBao refusing to decrypt for it, for example) never holds back the others.
func (c *Compiler) compileEach(ctx context.Context, events []statechange.Event) []orgFailure {
	byOrg := map[uuid.UUID][]statechange.Event{}
	var orgs []uuid.UUID
	for _, ev := range events {
		if byOrg[ev.OrganizationID] == nil {
			orgs = append(orgs, ev.OrganizationID)
		}
		byOrg[ev.OrganizationID] = append(byOrg[ev.OrganizationID], ev)
	}
	var failed []orgFailure
	for _, org := range orgs {
		if err := c.compileOrg(systemContext(ctx, org), org, byOrg[org]); err != nil {
			failed = append(failed, orgFailure{org: org, err: fmt.Errorf("organization %s: %w", org, err)})
		}
	}
	return failed
}

func systemContext(ctx context.Context, org uuid.UUID) context.Context {
	return principal.With(ctx, principal.Principal{Kind: principal.KindSystem, Display: "compiler", OrganizationID: org})
}

// rendered is the new bundle of one device, before signing.
type rendered struct {
	device  uuid.UUID
	oldSeq  int64
	schema  int
	content [32]byte
	payload []byte
	omitted []omittedEntry
	// seenReadAt is the device's compile_warnings_read_at in the snapshot; the publish commits only while it is
	// unchanged, so a compile that judged the device since makes it a conflict (PDK-923a).
	seenReadAt *time.Time
	// forced: the content equals the latest bundle and a forced state change publishes it anyway (plan M6c
	// decision 19).
	forced bool
	// rollout is the open configuration rollout whose wave the device is in (plan M11 decision 30).
	rollout uuid.NullUUID
	// warnings are the compile warnings of the device (PDK-918), also set when the content is unchanged.
	warnings []compileWarning
	// icons are the catalog icons the bundle names, by entry ID (architect decision A10-14).
	icons map[string]catalogIcon
	// tooLarge: the bundle exceeded MaxEnvelopeBytes and is not published; warnings holds only bundle_too_large
	// (plan M22 decisions 66 and 67).
	tooLarge bool
	// sealed are the bundle's configuration secrets with the sealing cache rows to write when it is committed.
	sealed sealedSecrets
}

// compileTarget is a device to compile with what decides its schema.
type compileTarget struct {
	id        uuid.UUID
	state     string
	seq       int64
	suspended bool
	v2        bool   // the agent reports bundle schema 2
	agent     string // the agent version of the last check-in
	forced    bool   // a forced state change targets the device (plan M6c decision 19)
	request   updateRequest
	name      *string // the device's managed name (ADR 0041); nil when not managed
	// reportOnly marks an adopted device before enforcement (plan M11 decision 41): its bundle only reports.
	reportOnly bool
	// osID, versionID and arch are the device's os-release ID and VERSION_ID and its reported architecture ("" when
	// unknown), which resolve catalog entries to packages (plan M13a decision 14).
	osID, versionID, arch string
	// secretsKey is the device's reported X25519 public key (nil without one), to which its secrets are sealed.
	secretsKey []byte
	// seenReadAt is the device's compile_warnings_read_at in the snapshot (PDK-923a).
	seenReadAt *time.Time
}

// identityLoader loads the organization's identity data at most once per snapshot.
type identityLoader struct {
	q  *pgstore.Queries
	id *app.Identity
}

func (l *identityLoader) get(ctx context.Context) (*app.Identity, error) {
	if l.id != nil {
		return l.id, nil
	}
	var err error
	l.id, err = app.LoadIdentity(ctx, l.q)
	return l.id, err
}

// orgInputs are everything a compile of an organization reads from PostgreSQL, taken in one snapshot (ADR 0005), so
// rendering and publishing run after that transaction closed (plan M17 amendment r point 7).
type orgInputs struct {
	targets []compileTarget
	defs    app.ManagedDefinitions
	overlay *rolloutOverlay
	// identity is nil unless a target renders schema 2 or an event named a user.
	identity *app.Identity
	keys     v2Trust
	// groups are the device groups of each target; latest is the content digest of each target's latest bundle (no
	// entry without a bundle).
	groups map[uuid.UUID][]uuid.UUID
	latest map[uuid.UUID][]byte
	// secrets are the organization's configuration secrets and the targets' sealed values.
	secrets *orgSecrets
	// readAt is the database clock at the start of the snapshot read; it orders the warning writes of compiles that
	// saw the same bundle_seq (PDK-923).
	readAt time.Time
}

// readInputs reads the inputs of the devices in the scopes of events in one read-only snapshot and closes it before it
// returns: nothing is rendered, signed or written inside it, which keeps the transaction within the 10 s target for
// 70 000 devices (plan M17 amendment r point 7). keys carries the Transit key material read before.
func (c *Compiler) readInputs(ctx context.Context, org uuid.UUID, events []statechange.Event, keys v2Trust, renderAt time.Time) (orgInputs, error) {
	in := orgInputs{keys: keys}
	// One snapshot for every read of the round: a change set and its rollout commit together, so the definitions, the
	// update settings and the overlay never come from different sides of a staged apply or of a rollout's revert.
	err := c.pool.InOrgSnapshot(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		var err error
		if in.readAt, err = q.CompileReadAt(ctx); err != nil {
			return fmt.Errorf("read compile stamp: %w", err)
		}
		identity := &identityLoader{q: q}
		ids, forced, err := expand(ctx, q, events, identity)
		if err != nil || len(ids) == 0 {
			return err
		}
		if in.keys.DMS, err = loadDMS(ctx, q); err != nil {
			return err
		}
		if in.keys.Inventory, err = c.inventory(ctx, q); err != nil {
			return err
		}
		if in.keys.Supervisor, err = supervisorPackages(ctx, q); err != nil {
			return err
		}
		if in.keys.Updates, err = loadUpdates(ctx, q); err != nil {
			return err
		}
		if in.keys.Reboot, err = loadReboot(ctx, q); err != nil {
			return err
		}
		if in.keys.Desktop, err = loadDesktop(ctx, q); err != nil {
			return err
		}
		if in.keys.Disk, err = loadDisk(ctx, q); err != nil {
			return err
		}
		if in.keys.Watch, in.keys.WatchRefused, err = loadWatchedUnits(ctx, q); err != nil {
			return err
		}
		if in.keys.Software, err = loadSoftware(ctx, q, org, c.cfg.Credentials, renderAt); err != nil {
			return err
		}
		in.keys.Software.approvalGate = c.approvalAgent
		if in.keys.Network, err = loadNetwork(ctx, q, ids); err != nil {
			return err
		}
		rows, err := q.ListCompileTargets(ctx, ids)
		if err != nil {
			return err
		}
		if in.defs, err = app.LoadManagedDefinitions(ctx, q); err != nil {
			return err
		}
		if in.overlay, err = loadOverlay(ctx, q); err != nil {
			return err
		}
		memberships, err := q.ListDeviceGroupIDsOfDevices(ctx, ids)
		if err != nil {
			return err
		}
		in.groups = make(map[uuid.UUID][]uuid.UUID, len(ids))
		for _, m := range memberships {
			in.groups[m.DeviceID] = append(in.groups[m.DeviceID], m.DeviceGroupID)
		}
		latest, err := q.ListLatestBundleContents(ctx, ids)
		if err != nil {
			return err
		}
		in.latest = make(map[uuid.UUID][]byte, len(latest))
		for _, b := range latest {
			in.latest[b.DeviceID] = b.ContentSha256
		}
		if in.secrets, err = loadSecrets(ctx, q, ids); err != nil {
			return err
		}
		v2 := false
		for _, row := range rows {
			t := compileTarget{id: row.ID, state: row.State, seq: row.BundleSeq, suspended: row.LoginsSuspended,
				v2: slices.Contains(row.SchemaVersions, int32(bundle.SchemaVersion2)), forced: forced[row.ID], agent: row.AgentVersion,
				request: updateRequest{version: row.AgentUpdateRequestedVersion, at: row.AgentUpdateRequestedAt}}
			t.name, t.reportOnly = row.Name, row.ConfigMode == device.ConfigModeReportOnly
			t.osID, t.versionID, t.arch = row.OsID, row.OsVersionID, row.Arch
			t.secretsKey, t.seenReadAt = row.SecretsPublicKey, row.CompileWarningsReadAt
			v2 = v2 || (t.v2 && device.Compiled(t.state))
			in.targets = append(in.targets, t)
		}
		if v2 {
			if _, err := identity.get(ctx); err != nil {
				return err
			}
		}
		in.identity = identity.id
		return nil
	})
	return in, err
}

// maxConflictRounds bounds how often one compile reads again for the devices whose guarded write met a concurrent
// change; beyond it the compile fails, so the consumer requeues its batch and nothing is lost.
const maxConflictRounds = 3

// writeBatchSize is the number of devices whose compile results one short write transaction records (plan M17
// amendment r point 7).
const writeBatchSize = 500

// UploadTimeout bounds the bundle upload inside a commit's transaction, which holds the device's row lock: an
// organization-role transaction must end within 10 s (plan M17 amendment r points 1 and 7). A commit covers one
// device, so one upload at most this long keeps it within that target. A timeout rolls the transaction back, and the
// version is reused by the next compile.
const UploadTimeout = 5 * time.Second

// errSeqConflict reports a device whose bundle_seq moved on between the compile's snapshot and its write.
var errSeqConflict = errors.New("bundle_seq changed concurrently")

// compileOrg compiles the devices in the scopes of events. A device whose guarded write met a concurrent change was
// left alone by that write; it is compiled again from a new snapshot, so its bundle reflects the latest inputs and no
// update is lost (plan M17 amendment r point 7).
func (c *Compiler) compileOrg(ctx context.Context, org uuid.UUID, events []statechange.Event) error {
	if slices.ContainsFunc(events, func(ev statechange.Event) bool { return ev.Scope == statechange.ScopeOrg }) {
		if err := c.dropLadderIfOff(ctx, org); err != nil {
			return fmt.Errorf("time-ticket ladder: %w", err)
		}
	}
	for round := 1; ; round++ {
		conflicts, err := c.compileOrgOnce(ctx, org, events)
		if err != nil || len(conflicts) == 0 {
			return err
		}
		if round == maxConflictRounds {
			return fmt.Errorf("%d devices after %d rounds: %w", len(conflicts), round, errSeqConflict)
		}
		slog.InfoContext(ctx, "recompiling devices a concurrent compile moved on", "organization_id", org, "devices", len(conflicts))
		// Not forced: the concurrent writer already published a new version, so only the content must catch up.
		events = make([]statechange.Event, len(conflicts))
		for i, d := range conflicts {
			events[i] = statechange.Event{OrganizationID: org, Scope: statechange.ScopeDevice, ID: d}
		}
	}
}

// compileOrgOnce reads, renders and publishes once and returns the devices whose guarded write met a concurrent change.
func (c *Compiler) compileOrgOnce(ctx context.Context, org uuid.UUID, events []statechange.Event) ([]uuid.UUID, error) {
	var todo []rendered
	var failures []renderFailure
	var seen []pgstore.SetDeviceCompiledPlatformParams
	// checked are the bundles each compiled device keeps, for the render time renderAt (architect decision A10-27).
	var checked []pgstore.MarkDenialLockCheckedParams
	renderAt := c.now()
	warnings := map[uuid.UUID]deviceWarnings{}
	keys, err := c.keys(ctx)
	if err != nil {
		return nil, err
	}
	in, err := c.readInputs(ctx, org, events, keys, renderAt)
	if err != nil {
		return nil, err
	}
	defer in.secrets.wipe()
	if c.afterRead != nil {
		c.afterRead()
	}
	for _, t := range in.targets {
		r, changed, failure, err := c.render(ctx, org, t, in.defs, in.overlay, in.identity, in.keys, in.groups[t.id], in.latest[t.id], in.secrets)
		if err != nil {
			return nil, fmt.Errorf("render %s: %w", t.id, err)
		}
		if failure != nil {
			failures = append(failures, *failure)
			// A blocked render judges the device too: it keeps its bundle, so an outdated compile holding a changed
			// bundle must not publish over it (PDK-923a). Its warning rows stay those of the bundle it keeps.
			warnings[t.id] = deviceWarnings{seq: t.seq, readAt: in.readAt, keepRows: true}
		} else {
			warnings[t.id] = deviceWarnings{seq: t.seq, warnings: r.warnings, tooLarge: r.tooLarge, readAt: in.readAt}
		}
		// A blocked device is recorded too: its compile was attempted with these values, and the failure is
		// recorded once, not on every reconcile round.
		seen = append(seen, pgstore.SetDeviceCompiledPlatformParams{ID: t.id, Arch: t.arch, OsID: t.osID, OsVersionID: t.versionID,
			AgentVersion: t.agent, BundleSeq: t.seq})
		// Like seen, a blocked device is recorded too: otherwise the reconcile would select it every round.
		checked = append(checked, pgstore.MarkDenialLockCheckedParams{ID: t.id, BundleSeq: t.seq, CheckedAt: renderAt})
		if changed {
			todo = append(todo, r)
		}
	}
	c.recordFailures(ctx, failures)
	var publishErr error
	var conflicts []uuid.UUID
	if len(todo) > 0 {
		var committed []uuid.UUID
		committed, conflicts, publishErr = c.publish(ctx, org, todo)
		// A device whose bundle was not committed is retried by the reconcile loop: it keeps its old inputs.
		seen = slices.DeleteFunc(seen, func(p pgstore.SetDeviceCompiledPlatformParams) bool {
			return slices.ContainsFunc(todo, func(r rendered) bool { return r.device == p.ID }) && !slices.Contains(committed, p.ID)
		})
		checked = slices.DeleteFunc(checked, func(p pgstore.MarkDenialLockCheckedParams) bool {
			return slices.ContainsFunc(todo, func(r rendered) bool { return r.device == p.ID }) && !slices.Contains(committed, p.ID)
		})
		for i, p := range checked {
			if slices.Contains(committed, p.ID) {
				checked[i].BundleSeq++
			}
		}
		for i, p := range seen {
			if slices.Contains(committed, p.ID) {
				seen[i].BundleSeq++
			}
		}
		for _, r := range todo {
			if slices.Contains(committed, r.device) {
				warnings[r.device] = deviceWarnings{seq: r.oldSeq + 1, warnings: r.warnings, readAt: in.readAt, published: true}
			} else {
				delete(warnings, r.device)
			}
		}
	}
	moved, warnErr := c.recordWarnings(ctx, org, warnings)
	for range moved {
		metricBundles.WithLabelValues("conflict").Inc()
	}
	conflicts = append(conflicts, moved...)
	return conflicts, errors.Join(publishErr, c.recordPlatform(ctx, seen), c.recordDenialLocks(ctx, checked), warnErr)
}

// recordDenialLocks records the render time for each device whose bundle_seq is still the one this compile left:
// the committed bundle, or the unchanged or blocked one it kept. Every denial lock that ended before the render time is
// reflected in that bundle, so the reconcile selects only locks that end later (architect decision A10-27). The render
// time counts, not the publish time: a render before a lock's end that commits after it still names the denial. A
// device a concurrent compile moved on is skipped; that compile records its own render time. It writes in short
// transactions of writeBatchSize devices (plan M17 amendment r point 7).
func (c *Compiler) recordDenialLocks(ctx context.Context, checked []pgstore.MarkDenialLockCheckedParams) error {
	for batch := range slices.Chunk(checked, c.writeBatch) {
		if err := c.pool.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
			for _, p := range batch {
				if _, err := q.MarkDenialLockChecked(ctx, p); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}

// recordPlatform stores the architecture, os-release and agent version the compile of each device read, after its
// bundle is published, so that a failed publish is retried by the reconcile loop (PDK-695, PDK-799). They are the values of the
// compile's snapshot, not the current ones: a change after the snapshot stays visible to the next reconcile. A device
// a concurrent compile moved on is skipped; that compile records its own values. It writes in short transactions of
// writeBatchSize devices (plan M17 amendment r point 7).
func (c *Compiler) recordPlatform(ctx context.Context, seen []pgstore.SetDeviceCompiledPlatformParams) error {
	for batch := range slices.Chunk(seen, c.writeBatch) {
		if err := c.pool.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
			for _, p := range batch {
				if err := q.SetDeviceCompiledPlatform(ctx, p); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}

// specRenderFailed is the privileged action device.bundle_render_failed (actor: system).
var specRenderFailed = app.ActionSpec{Code: audit.CodeDeviceBundleRenderFailed}

// recordFailures records every blocked bundle; the device keeps its previous version (plan M3a decision 16).
func (c *Compiler) recordFailures(ctx context.Context, failures []renderFailure) {
	for _, f := range failures {
		metricBundles.WithLabelValues("render_failed").Inc()
		slog.ErrorContext(ctx, "bundle blocked; the device keeps its previous bundle", "device_id", f.device, "reason", f.reason)
		spec := specRenderFailed
		spec.Target = &audit.Target{Type: "device", ID: f.device.String()}
		spec.Params = map[string]any{"username": f.username, "reason": truncateReason(f.reason)}
		err := c.cfg.Runner.RunTx(ctx, app.ScopeOrg, spec, func(context.Context, *pgstore.Queries, app.Recorder) error {
			return problem.RenderFailed.WithDetail(f.reason)
		})
		if err != nil && !errors.Is(err, problem.RenderFailed) {
			slog.WarnContext(ctx, "recording the blocked bundle failed", "device_id", f.device, "error", err)
		}
	}
}

// specEntryOmitted is the privileged action device.bundle_entry_omitted (actor: system).
var specEntryOmitted = app.ActionSpec{Code: audit.CodeDeviceBundleEntryOmitted}

// recordOmissions records every sudo entry left out of a published bundle. Only published bundles get here, so each
// omission is recorded once per bundle version (plan M3.1 decision 7).
func (c *Compiler) recordOmissions(ctx context.Context, r rendered) {
	for _, o := range r.omitted {
		slog.WarnContext(ctx, "sudo entry omitted: a profile holds an invalid command", "device_id", r.device,
			"bundle_version", r.oldSeq+1, "reason", o.reason)
		spec := specEntryOmitted
		spec.Target = &audit.Target{Type: "device", ID: r.device.String()}
		spec.Params = map[string]any{"username": o.username, "reason": truncateReason(o.reason)}
		err := c.cfg.Runner.RunTx(ctx, app.ScopeOrg, spec, func(context.Context, *pgstore.Queries, app.Recorder) error {
			return nil
		})
		if err != nil {
			slog.WarnContext(ctx, "recording the omitted sudo entry failed", "device_id", r.device, "error", err)
		}
	}
}

func truncateReason(s string) string {
	if len(s) > 500 {
		return s[:500]
	}
	return s
}

// expand turns the scopes of events into the IDs of the affected devices; only active devices are compiled. forced
// holds the devices targeted by at least one forced event (plan M6c decision 19).
func expand(ctx context.Context, q *pgstore.Queries, events []statechange.Event, identity *identityLoader) (ids []uuid.UUID, forced map[uuid.UUID]bool, err error) {
	seen := map[uuid.UUID]bool{}
	forced = map[uuid.UUID]bool{}
	var force bool
	add := func(more []uuid.UUID) {
		for _, id := range more {
			if force {
				forced[id] = true
			}
			if !seen[id] {
				seen[id] = true
				ids = append(ids, id)
			}
		}
	}
	for _, ev := range events {
		force = ev.Force
		switch ev.Scope {
		case statechange.ScopeOrg:
			all, err := q.ListActiveDeviceIDs(ctx)
			if err != nil {
				return nil, nil, err
			}
			add(all)
		case statechange.ScopeDeviceGroup:
			members, err := q.ListActiveGroupMemberIDs(ctx, ev.ID)
			if err != nil {
				return nil, nil, err
			}
			add(members)
		case statechange.ScopeDevice:
			add([]uuid.UUID{ev.ID})
		case statechange.ScopeUser:
			id, err := identity.get(ctx)
			if err != nil {
				return nil, nil, err
			}
			add(id.AffectedDevices(ev.ID))
		}
	}
	return ids, forced, nil
}

// render builds the next bundle of an active device and reports whether its content differs from the last one.
// Agents that report schema 2 get v2 with the login and sudo resources; all others get v1 exactly as before (plan
// M3a decision 14a). A sudo entry that fails the server-side check blocks the device's bundle (failure); one with an
// invalid command is omitted and recorded once the bundle is published. A device outside the wave of the open
// rollout (overlay, nil without one) renders the before-state of the staged keys; a report-only device is never inside a
// wave (plan M11 decision 30), so it never carries a rollout and never counts. It reads nothing from PostgreSQL: groups
// are the device's groups and latest the content digest of its latest bundle (nil without one), both from the
// compile's snapshot.
func (c *Compiler) render(ctx context.Context, org uuid.UUID, t compileTarget, defs app.ManagedDefinitions,
	overlay *rolloutOverlay, id *app.Identity, keys v2Trust, groups []uuid.UUID, latest []byte, secrets *orgSecrets) (rendered, bool, *renderFailure, error) {
	if !device.Compiled(t.state) {
		return rendered{}, false, nil, nil
	}
	var rollout uuid.NullUUID
	if overlay != nil {
		switch {
		case !t.reportOnly && overlay.eligible(t.id):
			rollout = uuid.NullUUID{UUID: overlay.id, Valid: true}
		case overlay.beforeMissing:
			// Fail closed: without the before-state the device would get the staged change early or lose items.
			return rendered{}, false, &renderFailure{device: t.id,
				reason: "the before-state of configuration rollout " + overlay.id.String() + " is missing; the device keeps its previous bundle until the rollout is completed"}, nil
		default:
			defs, keys.Updates = overlay.apply(defs, keys.Updates)
			keys.Software = overlay.applySoftware(keys.Software)
		}
	}
	effective, fileWarnings := gateFiles(defs.Resolve(groups), t.agent)
	effective, triggerWarnings := refuseTriggers(effective)
	effective, unitWarnings := refuseUnits(effective)
	fileWarnings = append(fileWarnings, triggerWarnings...)
	fileWarnings = append(fileWarnings, unitWarnings...)
	resources, err := managedconfig.Resources(effective)
	if err != nil {
		return rendered{}, false, nil, err
	}
	schema := bundle.SchemaVersion
	var omitted []omittedEntry
	var v2 v2Trust
	var updatesSection *bundle.UpdatesSpec
	var diskSection *bundle.DiskSpec
	var rebootSection *bundle.Reboot
	var desktopSection *bundle.Desktop
	var softwareSection *bundle.SoftwareSpec
	var networkSection *bundle.Network
	var shadowedWiFi map[string][]string
	var warnings []compileWarning
	agent := bundle.AgentCfg{CheckinIntervalS: CheckinIntervalS}
	if t.v2 {
		v2 = keys
		if id == nil {
			return rendered{}, false, nil, errors.New("identity not read for a schema 2 device")
		}
		extra, omits, failure, err := c.renderV2(ctx, id, t)
		if err != nil || failure != nil {
			return rendered{}, false, failure, err
		}
		omitted = omits
		schema = bundle.SchemaVersion2
		resources = append(resources, extra...)
		var softwareHolds []bundle.Hold
		if keys.Software != nil {
			// Conflicts are dropped as UpdatesSection drops those of the holds (plan M13a decision 10): the smallest
			// version wins either way. A device outside the wave of a rollout that stages assignments already has their
			// before-state in keys.Software, holds included (plan M13c decision 3).
			var err error
			if softwareSection, softwareHolds, _, warnings, err = keys.Software.section(ctx, t.id, groups, t.osID, t.versionID, t.arch, t.agent); err != nil {
				return rendered{}, false, &renderFailure{device: t.id, reason: err.Error() +
					"; the device keeps its previous bundle until the catalog is fixed"}, nil
			}
		}
		if keys.Updates != nil {
			updatesSection = keys.Updates.section(groups, softwareHolds)
			agent.UpdatePolicy = keys.Updates.updatePolicy(groups)
			updatesSection.Holds = alignWithHolds(softwareSection, updatesSection.Holds)
		}
		if failure := softwareFailure(t.id, softwareSection); failure != nil {
			return rendered{}, false, failure, nil
		}
		agent.SupervisorPackages = supervisorFor(keys.Supervisor, t.id, t.agent, t.request, c.now())
		if keys.Disk != nil {
			diskSection = keys.Disk.section(groups)
		}
		var windows []bundle.SoftwareWindow
		if keys.Software != nil {
			windows = keys.Software.deviceWindows(ctx, t.id, groups)
		}
		rebootSection = keys.Reboot.section(groups, t.agent, windows)
		desktopSection = keys.Desktop.section(groups, t.agent)
		warnings = append(warnings, keys.Desktop.tooOld(groups, t.agent)...)
		var networkWarnings []compileWarning
		networkSection, shadowedWiFi, networkWarnings, err = keys.Network.section(t.id, groups)
		switch {
		case buildinfo.OlderRelease(t.agent, secretsAgent):
			// The section names configuration secrets, so only an agent that reads them gets it (plan M22 decision 29).
			// Its uses still reach sealSecrets, which drops each with secrets_unsupported and never carries it, so the
			// device shows why it has none (decisions 23 and 87); the section itself is removed after sealing.
			if err != nil {
				networkSection, shadowedWiFi = nil, nil
			} else {
				warnings = append(warnings, networkTooOld(networkSection)...)
			}
		case err != nil:
			return rendered{}, false, &renderFailure{device: t.id, reason: err.Error() +
				"; the device keeps its previous bundle until the network profiles are fixed"}, nil
		default:
			warnings = append(warnings, networkWarnings...)
		}
		for _, u := range keys.WatchRefused {
			warnings = append(warnings, compileWarning{code: WarningWatchedUnitRefused, params: map[string]any{"unit": warningResource(u)}})
		}
		bundle.SortResources(resources)
	}
	warnings = append(fileWarnings, warnings...)
	b := bundle.Bundle{
		SchemaVersion: schema, BundleVersion: t.seq + 1, DeviceID: t.id.String(),
		OrganizationID: org.String(), IssuedAt: c.now().UTC().Truncate(time.Second),
		Agent: agent, Resources: resources, Keys: v2.Keys,
		Revocation: v2.Revocation, DMS: v2.DMS, Inventory: v2.Inventory, Updates: updatesSection, Disk: diskSection,
	}
	if t.reportOnly {
		b.Mode = bundle.ModeReportOnly
	}
	if t.v2 {
		b.Hostname = hostnameSection(ctx, t)
		b.Watch = v2.Watch
		b.Software = softwareSection
		b.Reboot = rebootSection
		b.Desktop = desktopSection
		b.Network = networkSection
	}
	sealed, err := c.sealSecrets(ctx, org, t, c.secretUses(t.id, &b, shadowedWiFi), secrets)
	if err != nil {
		return rendered{}, false, nil, err
	}
	if buildinfo.OlderRelease(t.agent, secretsAgent) {
		b.Network = nil
	}
	warnings = append(warnings, sealed.warnings...)
	b.Secrets = sealed.list
	content, err := bundle.ContentSHA256(b)
	if err != nil {
		return rendered{}, false, nil, err
	}
	unchanged := latest != nil && bytes.Equal(latest, content[:])
	if unchanged && !t.forced {
		metricBundles.WithLabelValues("unchanged").Inc()
		return rendered{device: t.id, warnings: warnings}, false, nil, nil
	}
	payload, err := bundle.Encode(b)
	if err != nil {
		return rendered{}, false, nil, err
	}
	// The guard runs only here, after the unchanged-hash skip: a bundle the device already holds passed it when it was
	// published (plan M22 decision 67). The other warnings are dropped: they describe a bundle no device holds.
	if bound := base64.StdEncoding.EncodedLen(len(payload)) + envelopeOverhead; bound > c.cfg.MaxEnvelopeBytes {
		metricBundles.WithLabelValues("too_large").Inc()
		slog.WarnContext(ctx, "bundle exceeds the publishable size; the device keeps its previous bundle", "organization_id", org,
			"device_id", t.id, "bytes", bound, "limit", c.cfg.MaxEnvelopeBytes)
		return rendered{device: t.id, tooLarge: true, warnings: []compileWarning{{code: WarningBundleTooLarge,
			params: map[string]any{"bytes": bound, "limit": c.cfg.MaxEnvelopeBytes}}}}, false, nil, nil
	}
	return rendered{device: t.id, oldSeq: t.seq, seenReadAt: t.seenReadAt, schema: schema, content: content, payload: payload, omitted: omitted,
		forced: unchanged, rollout: rollout, warnings: warnings, icons: keys.Software.bundleIcons(b.Software), sealed: sealed}, true, nil, nil
}

// v2Trust are the key material, the revocation section, the organization's dead man's switch, the inventory section
// and the organization's updates of v2 bundles.
type v2Trust struct {
	Keys       *bundle.Keys       `json:"keys"`
	Revocation *bundle.Revocation `json:"revocation"`
	DMS        *bundle.DMS        `json:"-"` // per organization, not part of the reconcile digest
	// Inventory is the same for every organization; a new fleetd package recompiles every device (reconcile digest).
	Inventory *bundle.Inventory `json:"inventory"`
	// Supervisor are the supervisor packages of the current rollout and the share of devices its waves reached; a new
	// wave recompiles every device (reconcile digest).
	Supervisor *supervisorRelease `json:"supervisor"`
	// Updates are the organization's update settings and holds (plan M5b decision 4), not part of the digest.
	Updates *orgUpdates `json:"-"`
	// Reboot is the organization's reboot policy and its groups' overrides (ADR 0058), not part of the digest.
	Reboot *orgReboot `json:"-"`
	// Desktop is the organization's desktop policy and its groups' overrides (ADR 0062), not part of the digest.
	Desktop *orgDesktop `json:"-"`
	// Disk is the organization's disk unlock mode and its groups' overrides (plan M8d decision 46), not part of the
	// digest.
	Disk *orgDisk `json:"-"`
	// Watch is the organization's presence policy (plan M9 decision 39), nil without watched units; not part of the
	// digest.
	Watch *bundle.WatchSpec `json:"-"`
	// WatchRefused are the stored watched units left out of Watch (plan M22 decision 124), not part of the digest.
	WatchRefused []string `json:"-"`
	// Software is the organization's software catalog and assignments (plan M13a decision 14), not part of the digest.
	Software *orgSoftware `json:"-"`
	// Network are the organization's network profiles and the WireGuard entries of the compiled devices (plan M22
	// decision 29), not part of the digest.
	Network *orgNetwork `json:"-"`
}

// keys returns the keys object of v2 bundles — every version of command-signing and the latest of escrow-wrap
// (plan M4a decision 5) — and their revocation section: the feature flag and every version of revocation-signing
// (plan M4c decisions 1 and 3).
func (c *Compiler) keys(ctx context.Context) (v2Trust, error) {
	commandKeys, err := commandsign.PublicKeys(ctx, c.cfg.Keys)
	if err != nil {
		return v2Trust{}, err
	}
	version, pem, err := c.cfg.Keys.LatestPublicKeyPEM(ctx, escrow.KeyName)
	if err != nil {
		return v2Trust{}, fmt.Errorf("escrow-wrap public key: %w", err)
	}
	revocationKeys, err := revocationsign.PublicKeys(ctx, c.cfg.Keys)
	if err != nil {
		return v2Trust{}, err
	}
	rev := &bundle.Revocation{Enabled: c.cfg.RevocationEnabled, Keys: make([]bundle.SigningKey, len(revocationKeys))}
	for i, k := range revocationKeys {
		rev.Keys[i] = bundle.SigningKey{KeyID: k.KeyID, PublicKey: k.PublicKey}
	}
	ticketKeys, err := timeTicketKeys(ctx, c.cfg.Keys)
	if err != nil {
		return v2Trust{}, err
	}
	return v2Trust{
		Keys: &bundle.Keys{CommandSigning: commandKeys, EscrowWrap: &bundle.EncryptionKey{KeyID: escrow.KeyID(version), PublicKeyPEM: pem},
			TimeTicket: ticketKeys},
		Revocation: rev,
	}, nil
}

// publish signs all bundles in one batch, then per device increments bundle_seq, records the bundle row and uploads
// the envelope in one transaction, and finally points bp: at it. An upload failure rolls the transaction back, so
// the version is reused on retry and bp: only ever points to uploaded bundles. It returns the committed devices and,
// apart from the errors, the conflicts: devices whose bundle_seq moved on since the snapshot, which it left alone.
func (c *Compiler) publish(ctx context.Context, org uuid.UUID, todo []rendered) (committed, conflicts []uuid.UUID, err error) {
	pae := make([][]byte, len(todo))
	for i, r := range todo {
		pae[i] = dsse.PAE(bundle.PayloadType, r.payload)
	}
	sigs, err := c.signer.SignBatch(ctx, bundlesign.KeyName, pae)
	if err != nil {
		return nil, nil, err
	}
	var errs []error
	iconErrs := c.uploadIcons(ctx, org, todo)
	for i, r := range todo {
		env, err := dsse.New(bundle.PayloadType, r.payload, dsse.Signature{
			KeyID: bundlesign.KeyID(sigs[i].KeyVersion), Sig: base64.StdEncoding.EncodeToString(sigs[i].Value),
		}).Encode()
		if err == nil && len(env) > c.cfg.MaxEnvelopeBytes {
			err = fmt.Errorf("envelope of %d bytes exceeds the limit of %d", len(env), c.cfg.MaxEnvelopeBytes)
		}
		for _, ic := range r.icons {
			if err == nil {
				err = iconErrs[ic.sha256]
			}
		}
		if err == nil {
			err = c.commit(ctx, org, r, env)
		}
		if errors.Is(err, errSeqConflict) {
			metricBundles.WithLabelValues("conflict").Inc()
			conflicts = append(conflicts, r.device)
			continue
		}
		if err != nil {
			metricBundles.WithLabelValues("failed").Inc()
			errs = append(errs, fmt.Errorf("device %s: %w", r.device, err))
			continue
		}
		committed = append(committed, r.device)
		if r.forced {
			metricBundles.WithLabelValues("forced").Inc()
		} else {
			metricBundles.WithLabelValues("new").Inc()
		}
		c.recordOmissions(ctx, r)
	}
	return committed, conflicts, errors.Join(errs...)
}

// uploadIcons writes each catalog icon the bundles of todo name once to the bundles bucket, content-addressed, so that
// a bundle's pointer only ever names uploaded icons (architect decision A10-14). It returns the upload errors by icon
// digest; a bundle naming a failed icon is not committed and is retried like a failed bundle upload.
func (c *Compiler) uploadIcons(ctx context.Context, org uuid.UUID, todo []rendered) map[string]error {
	done := map[string]error{}
	for _, r := range todo {
		for _, ic := range r.icons {
			if _, ok := done[ic.sha256]; ok {
				continue
			}
			done[ic.sha256] = c.uploadIcon(ctx, IconObjectKey(org, ic.sha256), ic)
		}
	}
	return done
}

// uploadIcon puts an icon unless its object exists: the key is content-addressed, so an existing object already holds
// these bytes and every publish would otherwise upload every icon again.
func (c *Compiler) uploadIcon(ctx context.Context, key string, ic catalogIcon) error {
	c.iconsMu.Lock()
	stored := c.iconsStored[key]
	c.iconsMu.Unlock()
	if stored {
		return nil
	}
	_, found, err := c.store.Size(ctx, key)
	if err == nil && !found {
		err = c.store.Put(ctx, key, "image/png", "private, max-age=86400", ic.data)
	}
	if err != nil {
		return fmt.Errorf("upload catalog icon %s: %w", ic.sha256, err)
	}
	c.iconsMu.Lock()
	c.iconsStored[key] = true
	c.iconsMu.Unlock()
	return nil
}

// commit records and uploads one bundle and updates its pointer, in a transaction of its own for this one device.
func (c *Compiler) commit(ctx context.Context, org uuid.UUID, r rendered, envelope []byte) error {
	version := r.oldSeq + 1
	key := ObjectKey(org, r.device, version)
	sum := sha256.Sum256(envelope)
	digests := make(map[string]string, len(r.icons))
	for entry, ic := range r.icons {
		digests[entry] = ic.sha256
	}
	icons, err := json.Marshal(digests)
	if err != nil {
		return err
	}
	err = c.pool.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		n, err := q.SetDeviceBundleSeq(ctx, pgstore.SetDeviceBundleSeqParams{ID: r.device, OldSeq: r.oldSeq, NewSeq: version,
			SeenReadAt: r.seenReadAt})
		if err != nil {
			return err
		}
		if n != 1 {
			return errSeqConflict
		}
		if err := q.InsertBundle(ctx, pgstore.InsertBundleParams{
			DeviceID: r.device, Version: version, OrganizationID: org, ContentSha256: r.content[:],
			EnvelopeSha256: sum[:], ObjectKey: key, SchemaVersion: int32(r.schema), //nolint:gosec // 1 or 2
			ConfigRolloutID: r.rollout, Icons: icons,
		}); err != nil {
			return err
		}
		if err := q.MarkBundleObjectSuperseded(ctx, pgstore.MarkBundleObjectSupersededParams{
			DeviceID: r.device, NewVersion: version, DueAt: c.now().Add(PruneGrace),
		}); err != nil {
			return err
		}
		if err := recordSealed(ctx, q, org, r); err != nil {
			return err
		}
		// The upload stays inside the transaction: the row lock on bundle_seq is what keeps a concurrent compile from
		// writing the same versioned key. It is bounded so a stalling store cannot hold the transaction.
		putCtx, cancel := context.WithTimeout(ctx, UploadTimeout)
		defer cancel()
		return c.store.Put(putCtx, key, "application/vnd.dsse.envelope.v1+json", "private, max-age=120", envelope)
	})
	if err != nil {
		return err
	}
	if err := c.cache.PutBundlePointer(ctx, r.device, devicecache.BundlePointer{
		Version: version, SHA256: hex.EncodeToString(sum[:]), ObjectKey: key, Icons: iconKeys(org, digests),
	}); err != nil {
		// Committed and uploaded; the reconcile loop sets the pointer.
		slog.WarnContext(ctx, "setting bundle pointer failed; the reconcile loop repairs it", "device_id", r.device, "error", err)
	}
	slog.InfoContext(ctx, "bundle published", "organization_id", org, "device_id", r.device, "version", version)
	return nil
}
