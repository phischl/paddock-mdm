package admin_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"aead.dev/minisign"
	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"
	"github.com/getkin/kin-openapi/routers"
	"github.com/getkin/kin-openapi/routers/legacy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/phischl/paddock-mdm/pkg/protocol"
	"github.com/phischl/paddock-mdm/server/internal/adapters/auditpg/auditstore"
	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/config"
	"github.com/phischl/paddock-mdm/server/internal/domain/agentrelease"
	"github.com/phischl/paddock-mdm/server/internal/domain/organization"
	"github.com/phischl/paddock-mdm/server/internal/platform/db"
	"github.com/phischl/paddock-mdm/server/internal/platform/httpx"
	"github.com/phischl/paddock-mdm/server/internal/ports"
	"github.com/phischl/paddock-mdm/server/internal/principal"
	"github.com/phischl/paddock-mdm/server/internal/problem"
	"github.com/phischl/paddock-mdm/server/internal/sessions"
	"github.com/phischl/paddock-mdm/server/internal/testsupport/pgtest"
	"github.com/phischl/paddock-mdm/server/internal/transport/http/admin"
	"github.com/phischl/paddock-mdm/server/internal/transport/http/admin/adminapi"
)

// fakeIdP is the identity provider of the handler tests: organizations, users and groups in memory.
type fakeIdP struct {
	mu      sync.Mutex
	fail    bool
	users   map[string]ports.NewIdentityUser // pk → user
	groups  map[string]string                // pk → name
	members map[string][]string              // group pk → user pks
	locked  map[string]bool                  // user pk → locked (and tokens revoked)
	// inactive are the deactivated users; failReactivation makes a lock fail after its deactivation.
	inactive         map[string]bool
	failReactivation bool
	// onLock runs at the start of LockUser, after the use case's first transaction committed.
	onLock func()
	// onEnsure runs at the start of EnsureOrganization with its context; its error is returned.
	onEnsure func(ctx context.Context) error
	// onEnsureGroup runs at the start of EnsureGroup, between the transactions of a user group's creation.
	onEnsureGroup func()
	// roleGroups are the direct members of the role groups RoleGroupsMembers lists; a group without a key is missing.
	roleGroups map[string][]ports.IdentityUser
	// failRoleGroups makes only RoleGroupsMembers fail, so a caller that swallowed a listing error would be caught.
	failRoleGroups bool
	// links counts the unexpired one-time links per user pk; failRevoke makes only ending them fail.
	links      map[string]int
	failRevoke bool
	// attrs are the user attributes set per pk, so a test sees an attribute the portal must never set.
	attrs map[string]map[string]any
}

// fakePKs numbers the users of every fake identity provider of the test binary.
var fakePKs atomic.Int64

func newFakeIdP() *fakeIdP {
	return &fakeIdP{users: map[string]ports.NewIdentityUser{}, groups: map[string]string{}, members: map[string][]string{},
		locked: map[string]bool{}, inactive: map[string]bool{}, links: map[string]int{}, attrs: map[string]map[string]any{}}
}

func (f *fakeIdP) err() error {
	if f.fail {
		return problem.UpstreamUnavailable
	}
	return nil
}

func (f *fakeIdP) DeleteOrganization(context.Context, string) (ports.OrgIdentityDeletion, error) {
	return ports.OrgIdentityDeletion{}, problem.Internal
}

func (f *fakeIdP) EnsureOrganization(ctx context.Context, _ string) (ports.OrgIdentityRefs, error) {
	if f.onEnsure != nil {
		if err := f.onEnsure(ctx); err != nil {
			return ports.OrgIdentityRefs{}, err
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.err(); err != nil {
		return ports.OrgIdentityRefs{}, err
	}
	return ports.OrgIdentityRefs{RootGroupPK: "r", AdminsGroupPK: "a", OperatorsGroupPK: "o", AuditorsGroupPK: "u", LockedGroupPK: "l"}, nil
}

func (f *fakeIdP) CreateUser(_ context.Context, _ string, u ports.NewIdentityUser) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.err(); err != nil {
		return "", err
	}
	for _, x := range f.users {
		if x.Username == u.Username {
			return "", ports.ErrUsernameTaken
		}
	}
	// Authentik pks are unique across the shared test database.
	pk := strconv.FormatInt(fakePKs.Add(1), 10)
	f.users[pk] = u
	return pk, nil
}

func (f *fakeIdP) UpdateUser(_ context.Context, pk, name, email string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	u := f.users[pk]
	u.Name, u.Email = name, email
	f.users[pk] = u
	return f.err()
}

func (f *fakeIdP) DeleteUser(_ context.Context, pk string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.users, pk)
	return f.err()
}

func (f *fakeIdP) RecoveryLink(_ context.Context, pk string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.err(); err != nil {
		return "", err
	}
	f.links[pk]++
	return "https://auth.test/if/flow/paddock-recovery/?flow_token=" + pk, nil
}

func (f *fakeIdP) RevokeRecoveryLinks(_ context.Context, pk string) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.err(); err != nil {
		return 0, err
	}
	if f.failRevoke {
		return 0, problem.UpstreamUnavailable
	}
	n := f.links[pk]
	delete(f.links, pk)
	return n, nil
}

func (f *fakeIdP) SetUserAttribute(_ context.Context, pk, key string, value any) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.attrs[pk] == nil {
		f.attrs[pk] = map[string]any{}
	}
	f.attrs[pk][key] = value
	return f.err()
}

func (f *fakeIdP) UserActive(_ context.Context, pk string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return !f.inactive[pk], f.err()
}

func (f *fakeIdP) LockUser(_ context.Context, _, pk string, reactivate bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.onLock != nil {
		f.onLock()
	}
	if err := f.err(); err != nil {
		return err
	}
	f.locked[pk], f.inactive[pk] = true, true
	if !reactivate {
		return nil
	}
	if f.failReactivation {
		return problem.UpstreamUnavailable
	}
	delete(f.inactive, pk)
	return nil
}

func (f *fakeIdP) UnlockUser(_ context.Context, _, pk string, activate bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.err(); err != nil {
		return err
	}
	if activate {
		delete(f.inactive, pk)
	}
	delete(f.locked, pk)
	return nil
}

func (f *fakeIdP) OrganizationUsers(context.Context, string) ([]ports.IdentityUser, error) {
	return nil, f.err()
}

func (f *fakeIdP) RoleGroupsMembers(_ context.Context, names []string) (map[string][]ports.IdentityUser, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[string][]ports.IdentityUser{}
	for _, n := range names {
		if m, ok := f.roleGroups[n]; ok {
			out[n] = m
		}
	}
	if f.failRoleGroups {
		return nil, problem.UpstreamUnavailable
	}
	return out, f.err()
}

func (f *fakeIdP) Superusers(context.Context) ([]ports.IdentityUser, error) {
	return nil, f.err()
}

func (f *fakeIdP) GroupReadable(context.Context, string) (bool, error) {
	return false, f.err()
}

func (f *fakeIdP) UsersVisible(context.Context) (bool, error) {
	return false, f.err()
}

func (f *fakeIdP) UserMembership(context.Context, string, string) (ports.IdentityUser, []string, bool, error) {
	return ports.IdentityUser{}, nil, false, f.err()
}

func (f *fakeIdP) EnsureGroup(_ context.Context, _, name string) (string, error) {
	if f.onEnsureGroup != nil {
		f.onEnsureGroup()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.err(); err != nil {
		return "", err
	}
	for pk, n := range f.groups {
		if n == name {
			return pk, nil
		}
	}
	pk := "g-" + uuid.NewString()
	f.groups[pk] = name
	return pk, nil
}

func (f *fakeIdP) FindGroup(_ context.Context, name string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for pk, n := range f.groups {
		if n == name {
			return pk, nil
		}
	}
	return "", f.err()
}

func (f *fakeIdP) DeleteGroup(_ context.Context, pk string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.groups, pk)
	delete(f.members, pk)
	return f.err()
}

func (f *fakeIdP) AddMember(_ context.Context, group, user string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.err(); err != nil {
		return err
	}
	if !slices.Contains(f.members[group], user) {
		f.members[group] = append(f.members[group], user)
	}
	return nil
}

func (f *fakeIdP) RemoveMember(_ context.Context, group, user string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.err(); err != nil {
		return err
	}
	f.members[group] = slices.DeleteFunc(f.members[group], func(x string) bool { return x == user })
	return nil
}

func (f *fakeIdP) GroupMembers(_ context.Context, group string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.members[group]), f.err()
}

func (f *fakeIdP) DeviceLoginGroups(_ context.Context, slug string) (map[string]ports.IdentityGroupMembers, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[string]ports.IdentityGroupMembers{}
	for pk, name := range f.groups {
		if strings.HasPrefix(name, organization.DeviceLoginGroupPrefix(slug)) {
			out[name] = ports.IdentityGroupMembers{PK: pk, Members: slices.Clone(f.members[pk])}
		}
	}
	return out, f.err()
}

func (f *fakeIdP) UpstreamGroups(_ context.Context, slug string) ([]ports.IdentityGroup, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var root []string
	for pk, n := range f.groups {
		if n == "paddock."+slug {
			root = f.members[pk]
		}
	}
	var out []ports.IdentityGroup
	for pk, n := range f.groups {
		if !strings.HasPrefix(n, "paddock.") && slices.ContainsFunc(f.members[pk], func(u string) bool { return slices.Contains(root, u) }) {
			out = append(out, ports.IdentityGroup{PK: pk, Name: n})
		}
	}
	return out, f.err()
}

// memoryStore keeps agent artifacts in memory, so that publishing can read them back (PDK-496).
type memoryStore struct {
	mu      sync.Mutex
	objects map[string][]byte
}

func (m *memoryStore) Put(_ context.Context, key, _, _ string, body []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.objects[key] = body
	return nil
}

func (m *memoryStore) SHA256(_ context.Context, key string) (string, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.objects[key]
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), ok, nil
}

type discardCommands struct{}

func (discardCommands) DeleteCommand(context.Context, uuid.UUID, uuid.UUID) error { return nil }

func (discardCommands) ReleaseResult(context.Context, uuid.UUID, uuid.UUID, string) (bool, error) {
	return true, nil
}

func (discardCommands) ClaimResult(_ context.Context, device, _ uuid.UUID, status string) (uuid.UUID, string, error) {
	return device, status, nil
}

type env struct {
	t         *testing.T
	keysDown  bool               // the fake bundle key source fails
	orgs      *app.Organizations // the organization use cases, for their test hooks
	handler   http.Handler
	keys      *admin.Keyring
	router    routers.Router
	super     *pgx.Conn
	writer    *db.AuditWriterPool
	writerDSN string // the same role, for statements the generated queries do not offer
	idp       *fakeIdP
	release   minisign.PrivateKey // signs agent releases the server accepts
	acme      uuid.UUID
	globex    uuid.UUID
	// disk is the escrow-wrap key and the escrow bucket of the disk recovery (plan M4b decision 14).
	disk *diskEscrow
	// stepUps are the step-up ID tokens, kept as Valkey would and verified as the escrow-reader would.
	stepUps *stepUpProofs
	// sessions are the server-side records of the portal sessions (plan M8s decision 12).
	sessions *fakeSessions
	// accounts are the login use cases of the handler, for the step-up role check (plan M8s decision 20).
	accounts *app.Accounts
	// identitySessions are the identity provider's sessions that End all sessions ends (plan M8f decision 16).
	identitySessions *fakeIdentitySessions
	// orgPool is the handler's organization pool, whose gate status cache a test refreshes after a status change.
	orgPool *db.OrgPool
}

func newEnv(t *testing.T) *env {
	t.Helper()
	return newEnvWith(t, nil)
}

// newEnvWith is newEnv with runner options and a change of the handler's dependencies (nil: none).
func newEnvWith(t *testing.T, deps func(*admin.Deps), opts ...app.RunnerOption) *env {
	t.Helper()
	ctx := context.Background()
	pg := pgtest.SharedPaddock(t)
	ag := pgtest.SharedAudit(t)
	orgPool, err := db.NewOrgPool(ctx, pg.API, db.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(orgPool.Close)
	platformPool, err := db.NewPlatformPool(ctx, pg.Platform, db.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(platformPool.Close)
	reader, err := db.NewAuditReader(ctx, ag.Reader, db.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(reader.Close)
	writer, err := db.NewAuditWriterPool(ctx, ag.Writer, db.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(writer.Close)
	super, err := pgx.Connect(ctx, pg.Super)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = super.Close(ctx) })

	key := make([]byte, 32)
	_, _ = rand.Read(key)
	keys := &admin.Keyring{}
	if err := keys.SetKeys(base64.StdEncoding.EncodeToString(key), ""); err != nil {
		t.Fatal(err)
	}
	runner := app.NewActionRunner(orgPool, platformPool, httpx.RequestID, opts...)
	idp := newFakeIdP()
	static, err := admin.NewStaticHandler(fstest.MapFS{"index.html": {Data: []byte(testIndex)}})
	if err != nil {
		t.Fatal(err)
	}
	releasePub, releaseKey, err := minisign.GenerateEdDSAKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, keys: keys, super: super, writer: writer, writerDSN: ag.Writer, idp: idp, release: releaseKey, disk: newDiskEscrow(t),
		stepUps: newStepUpProofs(), sessions: newFakeSessions(), identitySessions: &fakeIdentitySessions{}, orgPool: orgPool}
	escrowReader := newEscrowReader(t, pg.EscrowReader, e.stepUps, e.disk)
	escrowAccess := app.NewEscrowAccess(escrowReader, e.stepUps)
	verifyRelease := app.NewReleaseVerifier(releasePub)
	e.orgs = app.NewOrganizations(runner, platformPool, idp, app.NewUninstalls(runner, orgPool, discardCommands{}), false)
	bundleKeys := func(context.Context) ([]protocol.BundleKey, error) {
		if e.keysDown {
			return nil, problem.UpstreamUnavailable
		}
		return []protocol.BundleKey{{KeyID: "bundle-signing:v1", PublicKey: testBundleKey}}, nil
	}
	revocationKeys := func(context.Context) ([]protocol.BundleKey, error) {
		return []protocol.BundleKey{{KeyID: "revocation-signing:v1", PublicKey: testBundleKey}}, nil
	}
	d := admin.Deps{
		DeviceGroups:    app.NewDeviceGroups(runner, orgPool),
		Tokens:          app.NewEnrollmentTokens(runner, orgPool, bundleKeys, revocationKeys, nil, "https://device.test"),
		APITokens:       app.NewAPITokens(runner, orgPool),
		Declarative:     app.NewDeclarative(runner, orgPool),
		Devices:         app.NewDevices(runner, orgPool, discardCommands{}),
		Managed:         app.NewManagedConfig(runner, orgPool),
		Organizations:   e.orgs,
		Accounts:        app.NewAccounts(runner, orgPool, platformPool, e.sessions),
		Releases:        app.NewAgentReleases(runner, platformPool, &memoryStore{objects: map[string][]byte{}}, verifyRelease, verifyRelease, true),
		AgentUpdates:    app.NewAgentUpdates(runner, orgPool, noOffer{}),
		Uninstalls:      app.NewUninstalls(runner, orgPool, discardCommands{}),
		Conversions:     app.NewDiskConversions(runner, orgPool, discardCommands{}),
		Users:           app.NewUsers(runner, orgPool, idp),
		UserGroups:      app.NewUserGroups(runner, orgPool, idp),
		Logins:          app.NewLogins(runner, orgPool, idp),
		LoginSettings:   app.NewLoginSettings(runner, orgPool),
		WatchedUnits:    app.NewWatchedUnits(runner, orgPool),
		Privacy:         app.NewPrivacy(runner, orgPool),
		ReadAudit:       app.NewReadAudit(runner),
		LoginHistory:    app.NewLoginHistory(runner, orgPool, 24*time.Hour),
		Privileges:      app.NewPrivileges(runner, orgPool),
		Commands:        app.NewDeviceCommands(runner, orgPool),
		LocalAdmin:      app.NewLocalAdmin(runner, orgPool, escrowAccess),
		Autoinstall:     app.NewAutoinstall(runner, orgPool, "https://bundles.test"),
		Disk:            app.NewDisk(runner, orgPool, escrowAccess, e.disk),
		RecoveryExports: app.NewRecoveryExports(runner, platformPool, e.stepUps, escrowReader, time.Now),
		Revocations:     app.NewRevocations(runner, orgPool, e.stepUps, discardCommands{}, true),
		DMS:             app.NewDMS(runner, orgPool, discardCommands{}, true, false),
		Inventory:       app.NewInventory(orgPool),
		ConfigStatus:    app.NewConfigStatus(orgPool),
		AuditLog:        app.NewAuditLog(reader, orgPool),
		AuditIntegrity:  app.NewAuditIntegrity(reader),
		AuditExports:    app.NewAuditExports(runner, reader),
		Attention:       app.NewAttention(orgPool),
		Findings:        app.NewFindings(runner, orgPool),
		AccountList:     app.NewAccountList(orgPool),
		Overview:        app.NewOverview(orgPool),
		SecurityReview:  app.NewSecurityReview(orgPool),
		AccessReview:    app.NewAccessReview(runner, orgPool, reader),
		PatchSLA:        app.NewPatchSLA(runner, orgPool),
		Baseline:        app.NewBaseline(runner, orgPool),
		Approvals:       app.NewApprovals(runner, orgPool, platformPool, idp),
		ChangeRequests:  app.NewChangeRequests(runner, orgPool),
		PatchCompliance: app.NewPatchCompliance(runner, orgPool),
		Compliance:      app.NewComplianceDashboard(runner, orgPool),
		Diagnostics:     app.NewDiagnostics(runner, orgPool, nil, 24*time.Hour).WithDownload(escrowAccess, e.disk),
		MCPSettings:     app.NewMCPSettings(runner, orgPool, platformPool),
		MCPAccess:       app.NewMCPAccessService(orgPool, platformPool, admin.PrivilegedRoles),
		Runner:          runner,
		Keys:            keys,
		OIDC:            admin.NewOIDC(admin.OIDCConfig{}),
		StepUpTokens:    e.stepUps,
		Sessions:        e.sessions,
		EndSessions:     app.NewSessions(runner, e.sessions, e.identitySessions, e.identitySessions),
		AutoUnseal:      app.NewAutoUnseal(runner, platformPool, nil),
		PublicURL:       "https://admin.test",
		Static:          static,
	}
	d.ReleaseImports = app.NewReleaseImports(runner, platformPool, d.Releases, nil, config.ReleaseSource{})
	d.SoftwareSources = app.NewSoftwareSources(runner, orgPool)
	d.SoftwareCatalog = app.NewSoftwareCatalog(runner, orgPool)
	d.SoftwareStatus = app.NewSoftwareStatus(orgPool)
	if deps != nil {
		deps(&d)
	}
	handler := admin.NewHandler(d)
	e.accounts = d.Accounts

	spec, err := adminapi.GetSpec()
	if err != nil {
		t.Fatal(err)
	}
	spec.Servers = openapi3.Servers{{URL: "https://admin.test"}}
	router, err := legacy.NewRouter(spec)
	if err != nil {
		t.Fatal(err)
	}
	e.handler, e.router = handler, router
	e.acme = e.org("acme")
	e.globex = e.org("globex")
	return e
}

// org inserts an active organization with a unique slug.
func (e *env) org(prefix string) uuid.UUID {
	id := uuid.Must(uuid.NewV7())
	_, err := e.super.Exec(context.Background(), "INSERT INTO organization (id, slug, name, status) VALUES ($1, $2, $3, 'active')",
		id, prefix+"-"+id.String()[28:], prefix)
	if err != nil {
		e.t.Fatal(err)
	}
	return id
}

// session returns a cookie for a new admin account of org with role.
func (e *env) session(org uuid.UUID, role principal.Role) *http.Cookie {
	p := principal.Principal{Kind: principal.KindAdmin, ID: uuid.Must(uuid.NewV7()), Subject: uuid.NewString(),
		Display: string(role) + "@test", Role: role, OrganizationID: org}
	_, err := e.super.Exec(context.Background(), `INSERT INTO admin_account (id, organization_id, authentik_sub, username, display_name, role)
		VALUES ($1, $2, $3, $4, $4, $5)`, p.ID, org, p.Subject, p.Display, string(role))
	if err != nil {
		e.t.Fatal(err)
	}
	return e.cookie(p)
}

func (e *env) platformSession() *http.Cookie {
	p := principal.Principal{Kind: principal.KindPlatformAdmin, ID: uuid.Must(uuid.NewV7()), Subject: uuid.NewString(),
		Display: "root@test", Role: principal.RolePlatform}
	_, err := e.super.Exec(context.Background(), `INSERT INTO platform_admin (id, authentik_sub, username, display_name)
		VALUES ($1, $2, $3, $3)`, p.ID, p.Subject, p.Display)
	if err != nil {
		e.t.Fatal(err)
	}
	return e.cookie(p)
}

// steppedUp returns the session cookie after a step-up authentication at at (plan M4a decision 6).
func (e *env) steppedUp(c *http.Cookie, at time.Time) *http.Cookie {
	var sess admin.Session
	if err := e.keys.Open(admin.SessionCookie, c.Value, &sess); err != nil {
		e.t.Fatal(err)
	}
	sess.StepUpAt, sess.StepUpJTI, sess.StepUpClasses = at.Unix(), e.stepUps.issue(sess.Sub, at), []string{admin.StepUpWebAuthnClass}
	if principal.Kind(sess.Kind) == principal.KindPlatformAdmin {
		e.stepUps.withGroups(sess.StepUpJTI, []string{organization.PlatformAdminsGroup()})
	}
	v, err := e.keys.Seal(admin.SessionCookie, sess)
	if err != nil {
		e.t.Fatal(err)
	}
	return &http.Cookie{Name: admin.SessionCookie, Value: v}
}

// cookie returns a session cookie of p with its server-side record, as a login creates them.
func (e *env) cookie(p principal.Principal) *http.Cookie {
	sid := sessions.NewID()
	if _, err := e.sessions.Create(context.Background(), sid, sessions.Record{AccountID: p.ID, Kind: string(p.Kind), Role: string(p.Role),
		Org: p.OrganizationID}, admin.SessionAbsolute); err != nil {
		e.t.Fatal(err)
	}
	v, err := e.keys.Seal(admin.SessionCookie, admin.NewSession(p, sid, "en", time.Now()))
	if err != nil {
		e.t.Fatal(err)
	}
	return &http.Cookie{Name: admin.SessionCookie, Value: v}
}

type call struct {
	method, path string
	body         any
	cookie       *http.Cookie
	noCSRF       bool
	rawBody      string
	contentType  string            // default application/json
	headers      map[string]string // additional request headers
	skipReqCheck bool              // negative tests send requests that violate the contract on purpose
	ctx          context.Context   // the request context; default background
}

type result struct {
	status int
	header http.Header
	body   []byte
}

func (r result) decode(t *testing.T, v any) {
	t.Helper()
	if err := json.Unmarshal(r.body, v); err != nil {
		t.Fatalf("decode %s: %v", r.body, err)
	}
}

func (r result) problemCode(t *testing.T) string {
	t.Helper()
	var p httpx.Problem
	r.decode(t, &p)
	return p.Code
}

// do sends the request, validates request and response against api/openapi/admin.yaml.
func (e *env) do(c call) result {
	e.t.Helper()
	var body []byte
	switch {
	case c.rawBody != "":
		body = []byte(c.rawBody)
	case c.body != nil:
		body, _ = json.Marshal(c.body)
	}
	req := httptest.NewRequest(c.method, "https://admin.test"+c.path, bytes.NewReader(body))
	if c.ctx != nil {
		req = req.WithContext(c.ctx)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.contentType != "" {
		req.Header.Set("Content-Type", c.contentType)
	}
	for k, v := range c.headers {
		req.Header.Set(k, v)
	}
	if c.method != http.MethodGet && !c.noCSRF {
		req.Header.Set("X-Paddock-CSRF", "1")
	}
	if c.cookie != nil {
		req.AddCookie(c.cookie)
	}
	route, pathParams, err := e.router.FindRoute(req)
	if err != nil {
		e.t.Fatalf("%s %s is not in the OpenAPI contract: %v", c.method, c.path, err)
	}
	reqInput := &openapi3filter.RequestValidationInput{
		Request: req, PathParams: pathParams, Route: route,
		Options: &openapi3filter.Options{AuthenticationFunc: openapi3filter.NoopAuthenticationFunc},
	}
	if !c.skipReqCheck {
		if err := openapi3filter.ValidateRequest(context.Background(), reqInput); err != nil {
			e.t.Fatalf("request violates the contract: %v", err)
		}
		req.Body = io.NopCloser(bytes.NewReader(body))
	}
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	res := result{status: rec.Code, header: rec.Header(), body: rec.Body.Bytes()}
	respInput := &openapi3filter.ResponseValidationInput{
		RequestValidationInput: reqInput, Status: res.status, Header: res.header,
		Options: &openapi3filter.Options{IncludeResponseStatus: true},
	}
	respInput.SetBodyBytes(res.body)
	if err := openapi3filter.ValidateResponse(context.Background(), respInput); err != nil {
		e.t.Fatalf("%s %s: response %d violates the contract: %v\n%s", c.method, c.path, res.status, err, res.body)
	}
	if res.header.Get(httpx.HeaderRequestID) == "" {
		e.t.Fatal("response without X-Request-Id")
	}
	return res
}

// events returns the action rows recorded for a request ID.
func (e *env) events(requestID string) []string {
	e.t.Helper()
	rows, err := e.super.Query(context.Background(), "SELECT code || ':' || coalesce(outcome, status) || ':' || coalesce(error_code, '') FROM action WHERE correlation_id = $1", requestID)
	if err != nil {
		e.t.Fatal(err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		e.t.Fatal(err)
	}
	return out
}

func (e *env) expectEvent(r result, want string) {
	e.t.Helper()
	got := e.events(r.header.Get(httpx.HeaderRequestID))
	if len(got) != 1 || got[0] != want {
		e.t.Fatalf("audit for request: %v, want exactly [%s]", got, want)
	}
}

func TestDeviceGroupLifecycle(t *testing.T) {
	e := newEnv(t)
	alice := e.session(e.acme, principal.RoleOrgAdmin)

	created := e.do(call{method: "POST", path: "/api/v1/device-groups", cookie: alice, body: map[string]any{"name": "Laptops", "description": "all laptops"}})
	if created.status != http.StatusCreated {
		t.Fatalf("create: %d %s", created.status, created.body)
	}
	e.expectEvent(created, "device_group.created:success:")
	var g adminapi.DeviceGroup
	created.decode(t, &g)
	if created.header.Get("Location") != "/api/v1/device-groups/"+g.Id.String() {
		t.Fatalf("Location %q", created.header.Get("Location"))
	}

	got := e.do(call{method: "GET", path: "/api/v1/device-groups/" + g.Id.String(), cookie: alice})
	if got.status != http.StatusOK {
		t.Fatalf("get: %d", got.status)
	}
	if len(e.events(got.header.Get(httpx.HeaderRequestID))) != 0 {
		t.Fatal("a read was audited")
	}

	renamed := e.do(call{method: "PATCH", path: "/api/v1/device-groups/" + g.Id.String(), cookie: alice, body: map[string]any{"name": "Notebooks"}})
	if renamed.status != http.StatusOK {
		t.Fatalf("rename: %d %s", renamed.status, renamed.body)
	}
	e.expectEvent(renamed, "device_group.updated:success:")

	dup := e.do(call{method: "POST", path: "/api/v1/device-groups", cookie: alice, body: map[string]any{"name": "Notebooks"}})
	if dup.status != http.StatusConflict || dup.problemCode(t) != "name_taken" {
		t.Fatalf("duplicate: %d %s", dup.status, dup.body)
	}
	e.expectEvent(dup, "device_group.created:failure:name_taken")

	list := e.do(call{method: "GET", path: "/api/v1/device-groups?page_size=10", cookie: alice})
	var page adminapi.DeviceGroupPage
	list.decode(t, &page)
	if list.status != http.StatusOK || len(page.Items) != 1 || page.Total != 1 || page.Items[0].Name != "Notebooks" {
		t.Fatalf("list: %d %s", list.status, list.body)
	}

	deleted := e.do(call{method: "DELETE", path: "/api/v1/device-groups/" + g.Id.String(), cookie: alice})
	if deleted.status != http.StatusNoContent {
		t.Fatalf("delete: %d", deleted.status)
	}
	e.expectEvent(deleted, "device_group.deleted:success:")

	gone := e.do(call{method: "DELETE", path: "/api/v1/device-groups/" + g.Id.String(), cookie: alice})
	if gone.status != http.StatusNotFound || gone.problemCode(t) != "not_found" {
		t.Fatalf("second delete: %d %s", gone.status, gone.body)
	}
	e.expectEvent(gone, "device_group.deleted:failure:not_found")
}

func TestValidationAndRejectionsAreAudited(t *testing.T) {
	e := newEnv(t)
	alice := e.session(e.acme, principal.RoleOrgAdmin)
	bob := e.session(e.acme, principal.RoleOrgAuditor)

	empty := e.do(call{method: "POST", path: "/api/v1/device-groups", cookie: alice, body: map[string]any{"name": ""}, skipReqCheck: true})
	if empty.status != http.StatusBadRequest || empty.problemCode(t) != "invalid_request" {
		t.Fatalf("empty name: %d %s", empty.status, empty.body)
	}
	e.expectEvent(empty, "device_group.created:failure:invalid_request")

	malformed := e.do(call{method: "POST", path: "/api/v1/device-groups", cookie: alice, rawBody: "{", skipReqCheck: true})
	if malformed.status != http.StatusBadRequest {
		t.Fatalf("malformed body: %d", malformed.status)
	}
	e.expectEvent(malformed, "device_group.created:failure:invalid_request")

	badID := e.do(call{method: "PATCH", path: "/api/v1/device-groups/not-a-uuid", cookie: alice, body: map[string]any{"name": "x"}, skipReqCheck: true})
	if badID.status != http.StatusBadRequest {
		t.Fatalf("bad id: %d", badID.status)
	}
	e.expectEvent(badID, "device_group.updated:failure:invalid_request")

	noCSRF := e.do(call{method: "POST", path: "/api/v1/device-groups", cookie: alice, body: map[string]any{"name": "x"}, noCSRF: true, skipReqCheck: true})
	if noCSRF.status != http.StatusForbidden || noCSRF.problemCode(t) != "csrf_missing" {
		t.Fatalf("no CSRF: %d %s", noCSRF.status, noCSRF.body)
	}
	e.expectEvent(noCSRF, "device_group.created:denied:csrf_missing")

	denied := e.do(call{method: "POST", path: "/api/v1/device-groups", cookie: bob, body: map[string]any{"name": "x"}})
	if denied.status != http.StatusForbidden || denied.problemCode(t) != "forbidden" {
		t.Fatalf("auditor create: %d %s", denied.status, denied.body)
	}
	e.expectEvent(denied, "device_group.created:denied:forbidden")

	unauth := e.do(call{method: "POST", path: "/api/v1/device-groups", body: map[string]any{"name": "x"}})
	if unauth.status != http.StatusUnauthorized || unauth.problemCode(t) != "unauthenticated" {
		t.Fatalf("unauthenticated: %d", unauth.status)
	}
	if n := len(e.events(unauth.header.Get(httpx.HeaderRequestID))); n != 0 {
		t.Fatal("unauthenticated request was audited")
	}
}

func TestCrossOrganizationIs404(t *testing.T) {
	e := newEnv(t)
	alice := e.session(e.acme, principal.RoleOrgAdmin)
	carol := e.session(e.globex, principal.RoleOrgAdmin)
	created := e.do(call{method: "POST", path: "/api/v1/device-groups", cookie: carol, body: map[string]any{"name": "Globex servers"}})
	var g adminapi.DeviceGroup
	created.decode(t, &g)

	for _, c := range []call{
		{method: "GET", path: "/api/v1/device-groups/" + g.Id.String(), cookie: alice},
		{method: "PATCH", path: "/api/v1/device-groups/" + g.Id.String(), cookie: alice, body: map[string]any{"name": "pwned"}},
		{method: "DELETE", path: "/api/v1/device-groups/" + g.Id.String(), cookie: alice},
	} {
		r := e.do(c)
		if r.status != http.StatusNotFound || r.problemCode(t) != "not_found" || strings.Contains(string(r.body), g.Id.String()) {
			t.Fatalf("%s as acme: %d %s", c.method, r.status, r.body)
		}
	}
	list := e.do(call{method: "GET", path: "/api/v1/device-groups", cookie: alice})
	if strings.Contains(string(list.body), g.Id.String()) {
		t.Fatal("acme list contains a globex group")
	}
}

func TestRoleBoundaries(t *testing.T) {
	e := newEnv(t)
	root := e.platformSession()
	alice := e.session(e.acme, principal.RoleOrgAdmin)
	operator := e.session(e.acme, principal.RoleOrgOperator)

	r := e.do(call{method: "GET", path: "/api/v1/device-groups", cookie: root})
	if r.status != http.StatusForbidden || r.problemCode(t) != "no_organization" {
		t.Fatalf("platform admin on /api/v1: %d %s", r.status, r.body)
	}
	r = e.do(call{method: "GET", path: "/api/platform/v1/organizations", cookie: alice})
	if r.status != http.StatusForbidden || r.problemCode(t) != "forbidden" {
		t.Fatalf("org admin on platform API: %d %s", r.status, r.body)
	}
	r = e.do(call{method: "GET", path: "/api/v1/audit-events", cookie: operator})
	if r.status != http.StatusForbidden {
		t.Fatalf("operator reading audit: %d", r.status)
	}
	me := e.do(call{method: "GET", path: "/api/v1/me", cookie: root})
	var m adminapi.Me
	me.decode(t, &m)
	if me.status != http.StatusOK || m.Role != adminapi.MeRolePlatformAdmin || m.Organization != nil {
		t.Fatalf("platform /me: %d %s", me.status, me.body)
	}
	me = e.do(call{method: "GET", path: "/api/v1/me", cookie: alice})
	me.decode(t, &m)
	if m.Organization == nil || m.Organization.Id != e.acme || m.Role != adminapi.MeRoleOrgAdmin {
		t.Fatalf("org /me: %s", me.body)
	}
	for _, l := range []string{"de", "en"} {
		locale := e.do(call{method: "PATCH", path: "/api/v1/me", cookie: alice, body: map[string]any{"locale": l}})
		locale.decode(t, &m)
		if locale.status != http.StatusOK || string(m.Locale) != l {
			t.Fatalf("set locale %s: %d %s", l, locale.status, locale.body)
		}
	}
	bad := e.do(call{method: "PATCH", path: "/api/v1/me", cookie: alice, body: map[string]any{"locale": "fr"}, skipReqCheck: true})
	if bad.status != http.StatusBadRequest {
		t.Fatalf("unsupported locale: %d", bad.status)
	}
	// The theme preference is stored on the account like the locale (plan M7c decision 1); a locale-only patch
	// keeps it, the default is system.
	if m.Theme != adminapi.MeThemeSystem {
		t.Fatalf("default theme %q, want system", m.Theme)
	}
	theme := e.do(call{method: "PATCH", path: "/api/v1/me", cookie: alice, body: map[string]any{"theme": "dark"}})
	theme.decode(t, &m)
	if theme.status != http.StatusOK || m.Theme != adminapi.MeThemeDark || m.Locale != adminapi.MeLocaleEn {
		t.Fatalf("set theme: %d %s", theme.status, theme.body)
	}
	if m.ClientIp == "" {
		t.Fatalf("PATCH /me without client_ip: %s", theme.body)
	}
	e.do(call{method: "PATCH", path: "/api/v1/me", cookie: alice, body: map[string]any{"locale": "de"}}).decode(t, &m)
	if m.Theme != adminapi.MeThemeDark || m.Locale != adminapi.MeLocaleDe {
		t.Fatalf("locale patch changed the theme: %+v", m)
	}
	e.do(call{method: "GET", path: "/api/v1/me", cookie: alice}).decode(t, &m)
	if m.Theme != adminapi.MeThemeDark {
		t.Fatalf("GET /me theme %q, want dark", m.Theme)
	}
	for _, body := range []map[string]any{{"theme": "blue"}, {}} {
		if r := e.do(call{method: "PATCH", path: "/api/v1/me", cookie: alice, body: body, skipReqCheck: true}); r.status != http.StatusBadRequest || r.problemCode(t) != "invalid_request" {
			t.Fatalf("PATCH /me %v: %d %s", body, r.status, r.body)
		}
	}
	e.do(call{method: "PATCH", path: "/api/v1/me", cookie: root, body: map[string]any{"theme": "light"}}).decode(t, &m)
	if m.Theme != adminapi.MeThemeLight {
		t.Fatalf("platform admin theme: %+v", m)
	}
	unknown := e.do(call{method: "GET", path: "/api/v1/me", cookie: &http.Cookie{Name: admin.SessionCookie, Value: "forged"}})
	if unknown.status != http.StatusUnauthorized {
		t.Fatalf("forged cookie: %d", unknown.status)
	}
}

// TestMeStepUpIsDevelopmentOnly: GET /api/v1/me carries the session's step-up time and the step-up timing only when
// the handler exposes them (PADDOCK_ENV=development); the shortened window is the one the runner enforces.
func TestMeStepUpIsDevelopmentOnly(t *testing.T) {
	at := time.Now().Add(-10 * time.Second).Truncate(time.Second)

	e := newEnv(t)
	alice := e.steppedUp(e.session(e.acme, principal.RoleOrgAdmin), at)
	if me := e.do(call{method: "GET", path: "/api/v1/me", cookie: alice}); me.status != http.StatusOK || strings.Contains(string(me.body), `"step_up":`) {
		t.Fatalf("production /me: %d %s", me.status, me.body)
	}

	e = newEnvWith(t, func(d *admin.Deps) { d.ExposeStepUp, d.StepUpMaxAuthAge = true, 15*time.Second }, app.WithStepUpWindow(30*time.Second))
	plain := e.session(e.acme, principal.RoleOrgAdmin)
	var m adminapi.Me
	e.do(call{method: "GET", path: "/api/v1/me", cookie: plain}).decode(t, &m)
	if m.StepUp == nil || m.StepUp.At != nil || m.StepUp.WindowSeconds != 30 || m.StepUp.MaxAuthAgeSeconds != 15 {
		t.Fatalf("development /me without a step-up: %+v", m.StepUp)
	}
	e.do(call{method: "GET", path: "/api/v1/me", cookie: e.steppedUp(plain, at)}).decode(t, &m)
	if m.StepUp == nil || m.StepUp.At == nil || !m.StepUp.At.Equal(at) || m.StepUp.MfaClasses == nil ||
		fmt.Sprint(*m.StepUp.MfaClasses) != "["+admin.StepUpWebAuthnClass+"]" {
		t.Fatalf("development /me after a step-up at %s: %+v", at, m.StepUp)
	}
}

func TestOrganizationProvisioning(t *testing.T) {
	e := newEnv(t)
	root := e.platformSession()
	slug := "org-" + uuid.NewString()[:8]

	e.idp.fail = true
	failed := e.do(call{method: "POST", path: "/api/platform/v1/organizations", cookie: root, body: map[string]any{"slug": slug, "name": "Initech"}})
	if failed.status != http.StatusBadGateway || failed.problemCode(t) != "upstream_unavailable" {
		t.Fatalf("authentik down: %d %s", failed.status, failed.body)
	}
	e.expectEvent(failed, "organization.created:failure:upstream_unavailable")

	e.idp.fail = false
	retried := e.do(call{method: "POST", path: "/api/platform/v1/organizations", cookie: root, body: map[string]any{"slug": slug, "name": "Initech"}})
	var o adminapi.Organization
	retried.decode(t, &o)
	if retried.status != http.StatusOK || o.Status != "active" {
		t.Fatalf("re-provisioning: %d %s", retried.status, retried.body)
	}
	e.expectEvent(retried, "organization.created:success:")

	taken := e.do(call{method: "POST", path: "/api/platform/v1/organizations", cookie: root, body: map[string]any{"slug": slug, "name": "Initech"}})
	if taken.status != http.StatusConflict || taken.problemCode(t) != "slug_taken" {
		t.Fatalf("slug taken: %d %s", taken.status, taken.body)
	}
	e.expectEvent(taken, "organization.created:failure:slug_taken")

	fresh := e.do(call{method: "POST", path: "/api/platform/v1/organizations", cookie: root, body: map[string]any{"slug": slug + "x", "name": "Initrode"}})
	if fresh.status != http.StatusCreated || fresh.header.Get("Location") == "" {
		t.Fatalf("create: %d %s", fresh.status, fresh.body)
	}
	invalid := e.do(call{method: "POST", path: "/api/platform/v1/organizations", cookie: root, body: map[string]any{"slug": "platform", "name": "x"}})
	if invalid.status != http.StatusBadRequest {
		t.Fatalf("reserved slug: %d", invalid.status)
	}
	e.expectEvent(invalid, "organization.created:failure:invalid_request")

	// Searched by slug: the shared test database holds the organizations of every package, more than one page.
	list := e.do(call{method: "GET", path: "/api/platform/v1/organizations?q=" + slug, cookie: root})
	if list.status != http.StatusOK || !strings.Contains(string(list.body), slug) {
		t.Fatalf("list: %d", list.status)
	}
	one := e.do(call{method: "GET", path: "/api/platform/v1/organizations/" + o.Id.String(), cookie: root})
	if one.status != http.StatusOK {
		t.Fatalf("get: %d", one.status)
	}
}

// A slow identity provider must not lose an organization create: provisioning continues after the client gave up,
// and a provider slower than the budget fails as upstream_unavailable, never as a 500 (PDK-351).
func TestOrganizationProvisioningBudget(t *testing.T) {
	e := newEnv(t)
	root := e.platformSession()
	slug := "org-" + uuid.NewString()[:8]

	ctx, cancel := context.WithCancel(context.Background())
	var provisioningErr error
	e.idp.onEnsure = func(pctx context.Context) error {
		cancel()
		provisioningErr = pctx.Err()
		return nil
	}
	gone := e.do(call{ctx: ctx, method: "POST", path: "/api/platform/v1/organizations", cookie: root, body: map[string]any{"slug": slug, "name": "Initech"}})
	if provisioningErr != nil {
		t.Fatalf("provisioning was aborted with the client: %v", provisioningErr)
	}
	var o adminapi.Organization
	gone.decode(t, &o)
	if gone.status != http.StatusCreated || o.Status != "active" {
		t.Fatalf("client gone: %d %s", gone.status, gone.body)
	}
	e.expectEvent(gone, "organization.created:success:")

	e.orgs.WithProvisioningBudget(50 * time.Millisecond)
	e.idp.onEnsure = func(pctx context.Context) error {
		<-pctx.Done()
		return pctx.Err()
	}
	slow := e.do(call{method: "POST", path: "/api/platform/v1/organizations", cookie: root, body: map[string]any{"slug": slug + "s", "name": "Initrode"}})
	if slow.status != http.StatusBadGateway || slow.problemCode(t) != "upstream_unavailable" {
		t.Fatalf("over budget: %d %s", slow.status, slow.body)
	}
	e.expectEvent(slow, "organization.created:failure:upstream_unavailable")

	e.idp.onEnsure = nil
	retried := e.do(call{method: "POST", path: "/api/platform/v1/organizations", cookie: root, body: map[string]any{"slug": slug + "s", "name": "Initrode"}})
	retried.decode(t, &o)
	if retried.status != http.StatusOK || o.Status != "active" {
		t.Fatalf("re-provisioning after the budget: %d %s", retried.status, retried.body)
	}
}

func TestAuditEvents(t *testing.T) {
	e := newEnv(t)
	alice := e.session(e.acme, principal.RoleOrgAdmin)
	now := time.Now().UTC()
	err := e.writer.InWriter(context.Background(), func(ctx context.Context, q *auditstore.Queries) error {
		if err := q.EnsureAuditPartition(ctx, now); err != nil {
			return err
		}
		if err := q.EnsureAuditPartition(ctx, now.AddDate(0, -1, 0)); err != nil {
			return err
		}
		orgs := []uuid.UUID{e.globex}
		for range 12 {
			orgs = append(orgs, e.acme)
		}
		for i, org := range orgs {
			_, err := q.InsertAuditEvent(ctx, auditstore.InsertAuditEventParams{
				EventID: uuid.Must(uuid.NewV7()), OrganizationID: org, OccurredAt: now.Add(-time.Duration(i) * time.Minute),
				RecordedAt: now, Code: "device_group.created", Outcome: "failure", Source: "portal",
				Actor: []byte(`{"type":"admin","display":"alice","step_up":false}`), Target: []byte(`{"type":"device_group","id":"x"}`),
				Params: []byte(`{"name":"g","error_code":"name_taken"}`), CorrelationID: "c", ObjectKey: "k",
			})
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	r := e.do(call{method: "GET", path: "/api/v1/audit-events?page_size=10", cookie: alice})
	var page adminapi.AuditEventPage
	r.decode(t, &page)
	if r.status != http.StatusOK || len(page.Items) != 10 || page.Total != 12 || page.TotalCapped || page.Sort != "-occurred_at" {
		t.Fatalf("page 1: %d %s", r.status, r.body)
	}
	if page.Items[0].ErrorCode == nil || *page.Items[0].ErrorCode != "name_taken" || page.Items[0].Params["error_code"] != nil {
		t.Fatalf("error_code not presented: %+v", page.Items[0])
	}
	r2 := e.do(call{method: "GET", path: "/api/v1/audit-events?page_size=10&page=2", cookie: alice})
	var page2 adminapi.AuditEventPage
	r2.decode(t, &page2)
	if len(page2.Items) != 2 || page2.Total != 12 || page2.Page != 2 {
		t.Fatalf("page 2: %s", r2.body)
	}
	if !page2.Items[0].OccurredAt.Before(page.Items[9].OccurredAt) {
		t.Fatal("page 2 does not continue page 1")
	}
	tooLarge := e.do(call{method: "GET", path: "/api/v1/audit-events?from=2026-01-01T00:00:00Z&to=2026-06-01T00:00:00Z", cookie: alice})
	if tooLarge.status != http.StatusBadRequest || tooLarge.problemCode(t) != "range_too_large" {
		t.Fatalf("range: %d %s", tooLarge.status, tooLarge.body)
	}
}

func TestStaticPortalAndHeaders(t *testing.T) {
	e := newEnv(t)
	for _, path := range []string{"/", "/device-groups", "/login-denied"} {
		req := httptest.NewRequest("GET", "https://admin.test"+path, nil)
		rec := httptest.NewRecorder()
		e.handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "<title>Paddock</title>") {
			t.Fatalf("%s: %d", path, rec.Code)
		}
		if csp := rec.Header().Get("Content-Security-Policy"); !cspWithNonce.MatchString(csp) {
			t.Fatalf("CSP %q", csp)
		}
	}
	req := httptest.NewRequest("GET", "https://admin.test/api/v1/nope", nil)
	req.AddCookie(e.session(e.acme, principal.RoleOrgAdmin))
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound || rec.Header().Get("Content-Type") != "application/problem+json" {
		t.Fatalf("unknown API path: %d %s", rec.Code, rec.Header().Get("Content-Type"))
	}
	if csp := rec.Header().Get("Content-Security-Policy"); csp != defaultCSP {
		t.Fatalf("API CSP %q", csp)
	}
	if hsts := rec.Header().Get("Strict-Transport-Security"); hsts != "max-age=31536000; includeSubDomains" {
		t.Fatalf("HSTS %q, want includeSubDomains (plan M12h decision 16)", hsts)
	}
	login := httptest.NewRequest("GET", "https://admin.test/api/auth/login?return_to=//evil", nil)
	rec = httptest.NewRecorder()
	e.handler.ServeHTTP(rec, login)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("login with //evil: %d", rec.Code)
	}
}

// noOffer is an offer source without a rollout.
type noOffer struct{}

func (noOffer) Offer(context.Context) (agentrelease.Offer, bool, error) {
	return agentrelease.Offer{}, false, nil
}
