package admin_test

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/platform/db"
	"github.com/phischl/paddock-mdm/server/internal/principal"
	"github.com/phischl/paddock-mdm/server/internal/testsupport/pgtest"
	"github.com/phischl/paddock-mdm/server/internal/transport/http/admin"
)

// feOrg is an organization of the four-eyes operation tests with two stepped-up administrators and an operator.
type feOrg struct {
	e                      *env
	id                     uuid.UUID
	alice, bob, operator   *http.Cookie
	slug, domain, fullName string
}

func newFEOrg(e *env) feOrg {
	org := e.org("fe")
	o := feOrg{e: e, id: org, alice: e.steppedUp(e.session(org, principal.RoleOrgAdmin), time.Now()),
		bob: e.steppedUp(e.session(org, principal.RoleOrgAdmin), time.Now()), operator: e.session(org, principal.RoleOrgOperator),
		slug: e.slug(org), domain: "fe" + org.String()[24:] + ".test", fullName: "fe-full"}
	return o
}

func (o feOrg) fourEyes(on bool) {
	o.e.exec(`INSERT INTO organization_approval_settings (organization_id, four_eyes_enabled) VALUES ($1, $2)
		ON CONFLICT (organization_id) DO UPDATE SET four_eyes_enabled = excluded.four_eyes_enabled`, o.id, on)
}

func (o feOrg) id1(sql string, args ...any) uuid.UUID {
	o.e.t.Helper()
	var id uuid.UUID
	if err := o.e.super.QueryRow(context.Background(), sql, args...).Scan(&id); err != nil {
		o.e.t.Fatal(err)
	}
	return id
}

func (o feOrg) text(sql string, args ...any) string {
	o.e.t.Helper()
	var s string
	if err := o.e.super.QueryRow(context.Background(), sql, args...).Scan(&s); err != nil {
		o.e.t.Fatal(err)
	}
	return s
}

// fullProfile creates a profile of class full, set up while four-eyes is off.
func (o feOrg) fullProfile() uuid.UUID {
	return o.e.profile(o.alice, map[string]any{"name": o.fullName, "class": "full"}).Id
}

func (o feOrg) deviceGroup(name string) uuid.UUID {
	return o.id1("INSERT INTO device_group (id, organization_id, name) VALUES ($1, $2, $3) RETURNING id", uuid.Must(uuid.NewV7()), o.id, name)
}

// assignment stores a profile assignment directly; subject nil is global.
func (o feOrg) assignment(profile uuid.UUID, subjectType string, subject, group *uuid.UUID) uuid.UUID {
	return o.id1(`INSERT INTO profile_assignment (id, organization_id, profile_id, subject_type, subject_id, device_group_id)
		VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`, uuid.Must(uuid.NewV7()), o.id, profile, subjectType, subject, group)
}

// user stores a user of the organization with its identity provider key.
func (o feOrg) user(name string) (uuid.UUID, string) {
	pk := "fe-" + uuid.NewString()[:13]
	return o.id1(`INSERT INTO app_user (id, organization_id, authentik_pk, username, display_name, source)
		VALUES ($1, $2, $3, $4, $4, 'local') RETURNING id`, uuid.Must(uuid.NewV7()), o.id, pk, name+"@"+o.domain), pk
}

func (o feOrg) device(hostname, state string, groups ...uuid.UUID) uuid.UUID {
	d := o.e.insertDevice(o.id, hostname+"-"+o.id.String()[24:], state)
	for _, g := range groups {
		o.e.exec("INSERT INTO device_group_member (organization_id, device_group_id, device_id) VALUES ($1, $2, $3)", o.id, g, d)
	}
	return d
}

// feRequest is one operation: its HTTP call and what a change request stores for it.
type feRequest struct {
	method, path string
	pathParams   map[string]string
	body         map[string]any
	// direct, when set, is the body of the refused direct call (an operation that leaves a row behind when refused).
	direct map[string]any
}

// feCase is one registry operation: setup prepares an organization with four-eyes off so that the operation reaches
// the gate; read is the organization's observable state that the operation changes, free of IDs and times, so the
// result of an approved change request compares with the result of the direct call with four-eyes off.
type feCase struct {
	op    string
	setup func(o feOrg) feRequest
	read  func(o feOrg, r feRequest) string
	// check runs on the organization after the approved execution.
	check func(t *testing.T, o feOrg, r feRequest)
}

// fileContent has bytes a lossy encoding would change: a CR LF pair, a tab, non-ASCII letters, a symbol outside the
// basic plane and a trailing blank.
const fileContent = "line one\r\n\tzwei: äöü ß\n☃ 𝄞 \n"

func feCases(t *testing.T) []feCase {
	sourceBody := func(t *testing.T) map[string]any {
		return map[string]any{"slug": "vendor", "name": "Vendor", "uris": []string{"https://apt.vendor.example/"},
			"suites": []string{"stable"}, "components": []string{"main"}, "signing_key": softwareKey(t, "ed25519.asc"),
			"fingerprint": "8a36 7815 ed96 74ed 9013  609a 8f03 dff0 eb10 e2e4"}
	}
	profileRow := func(o feOrg, name string) string {
		return o.text(`SELECT coalesce((SELECT class || '|' || lecture || '|' || require_password::text FROM permission_profile
			WHERE organization_id = $1 AND name = $2), 'none')`, o.id, name)
	}
	return []feCase{
		{
			op: "createPermissionProfile",
			setup: func(o feOrg) feRequest {
				return feRequest{method: "POST", path: "/api/v1/permission-profiles", body: map[string]any{"name": "fe-new", "class": "full", "lecture": "always"}}
			},
			read: func(o feOrg, _ feRequest) string { return profileRow(o, "fe-new") },
		},
		{
			op: "updatePermissionProfile",
			setup: func(o feOrg) feRequest {
				p := o.e.profile(o.operator, map[string]any{"name": "fe-p", "class": "restricted", "commands": []string{"/usr/bin/systemctl restart nginx.service"}})
				return feRequest{method: "PATCH", path: "/api/v1/permission-profiles/" + p.Id.String(), pathParams: map[string]string{"id": p.Id.String()},
					body: map[string]any{"class": "full"}}
			},
			read: func(o feOrg, _ feRequest) string { return profileRow(o, "fe-p") },
		},
		{
			op: "createProfileAssignment",
			setup: func(o feOrg) feRequest {
				return feRequest{method: "POST", path: "/api/v1/profile-assignments",
					body: map[string]any{"profile_id": o.fullProfile().String(), "subject_type": "global"}}
			},
			read: func(o feOrg, _ feRequest) string {
				return o.text(`SELECT count(*)::text FROM profile_assignment a JOIN permission_profile p ON p.id = a.profile_id
					WHERE a.organization_id = $1 AND p.name = $2 AND a.subject_type = 'global' AND a.device_group_id IS NULL`, o.id, o.fullName)
			},
		},
		{
			op: "updateProfileAssignment",
			setup: func(o feOrg) feRequest {
				a := o.assignment(o.fullProfile(), "global", nil, ptr(o.deviceGroup("fe-scope")))
				return feRequest{method: "PATCH", path: "/api/v1/profile-assignments/" + a.String(), pathParams: map[string]string{"id": a.String()},
					body: map[string]any{"device_group_id": nil}}
			},
			read: func(o feOrg, _ feRequest) string {
				return o.text(`SELECT coalesce(string_agg(coalesce(g.name, 'everywhere'), ','), 'none') FROM profile_assignment a
					LEFT JOIN device_group g ON g.id = a.device_group_id WHERE a.organization_id = $1`, o.id)
			},
		},
		{
			op: "createUser",
			setup: func(o feOrg) feRequest {
				if r := o.e.domains(o.id, o.domain); r.status != http.StatusOK {
					o.e.t.Fatalf("domains: %d %s", r.status, r.body)
				}
				o.assignment(o.fullProfile(), "global", nil, nil)
				return feRequest{method: "POST", path: "/api/v1/users", body: map[string]any{"username": "fe-new@" + o.domain, "display_name": "FE New"}}
			},
			read: func(o feOrg, _ feRequest) string {
				return o.text(`SELECT count(*)::text FROM app_user WHERE organization_id = $1 AND display_name = 'FE New' AND authentik_pk <> ''`, o.id)
			},
			check: func(t *testing.T, o feOrg, _ feRequest) {
				// The recovery link of the creation is discarded; the administrator issues one (plan M21 amendment 2026-12-09 b).
				u := o.id1("SELECT id FROM app_user WHERE organization_id = $1 AND display_name = 'FE New'", o.id)
				if r := o.e.do(call{method: "POST", path: "/api/v1/users/" + u.String() + "/enrolment-link", cookie: o.alice}); r.status != http.StatusCreated {
					t.Fatalf("enrolment link for the approved user: %d %s", r.status, r.body)
				}
			},
		},
		{
			op: "createUserGroup",
			setup: func(o feOrg) feRequest {
				profile := o.fullProfile()
				_, pk := o.user("fe-member")
				upstream := "up-" + uuid.NewString()[:8]
				idp := o.e.idp
				idp.mu.Lock()
				idp.groups["root-"+o.slug], idp.members["root-"+o.slug] = "paddock."+o.slug, []string{pk}
				idp.groups[upstream], idp.members[upstream] = "fe-upstream-"+upstream, []string{pk}
				// A grant reaches the new group between its two transactions (plan M8s decision 7g-sexies).
				idp.onEnsureGroup = func() {
					o.e.exec(`INSERT INTO profile_assignment (id, organization_id, profile_id, subject_type, subject_id)
						SELECT gen_random_uuid(), $1, $2, 'group', g.id FROM user_group g WHERE g.organization_id = $1
						AND NOT EXISTS (SELECT 1 FROM profile_assignment a WHERE a.subject_id = g.id)`, o.id, profile)
				}
				idp.mu.Unlock()
				return feRequest{method: "POST", path: "/api/v1/user-groups",
					body:   map[string]any{"slug": "fe-mirror", "name": "FE mirror", "upstream_group_id": upstream},
					direct: map[string]any{"slug": "fe-mirror-direct", "name": "FE mirror direct", "upstream_group_id": upstream}}
			},
			read: func(o feOrg, _ feRequest) string {
				return o.text(`SELECT coalesce((SELECT count(m.user_id)::text FROM user_group g LEFT JOIN user_group_member m ON m.group_id = g.id
					WHERE g.organization_id = $1 AND g.slug = 'fe-mirror' GROUP BY g.id), 'none')`, o.id)
			},
		},
		{
			op: "addUserGroupMember",
			setup: func(o feOrg) feRequest {
				g := o.id1(`INSERT INTO user_group (id, organization_id, slug, name, source, authentik_pk) VALUES ($1, $2, 'fe-pair', 'FE pair', 'local', $3)
					RETURNING id`, uuid.Must(uuid.NewV7()), o.id, "g-"+uuid.NewString()[:8])
				o.assignment(o.fullProfile(), "group", &g, nil)
				u, _ := o.user("fe-joiner")
				return feRequest{method: "POST", path: "/api/v1/user-groups/" + g.String() + "/members", pathParams: map[string]string{"id": g.String()},
					body: map[string]any{"user_id": u.String()}}
			},
			read: func(o feOrg, _ feRequest) string {
				return o.text(`SELECT count(*)::text FROM user_group_member m JOIN user_group g ON g.id = m.group_id
					WHERE g.organization_id = $1 AND g.slug = 'fe-pair'`, o.id)
			},
		},
		{
			op: "setDeviceGroups",
			setup: func(o feOrg) feRequest {
				g := o.deviceGroup("fe-root")
				o.assignment(o.fullProfile(), "global", nil, &g)
				o.user("fe-someone")
				d := o.device("fe-set", "active")
				return feRequest{method: "PUT", path: "/api/v1/devices/" + d.String() + "/groups", pathParams: map[string]string{"id": d.String()},
					body: map[string]any{"device_group_ids": []string{g.String()}}}
			},
			read: func(o feOrg, r feRequest) string {
				return o.text(`SELECT coalesce(string_agg(g.name, ','), 'none') FROM device_group_member m JOIN device_group g ON g.id = m.device_group_id
					WHERE m.device_id = $1`, r.pathParams["id"])
			},
		},
		deviceCase("approveDevice", "pending", "/approve"),
		deviceCase("releaseDeviceQuarantine", "quarantined", "/release-quarantine"),
		{
			op: "createManagedFile",
			setup: func(o feOrg) feRequest {
				return feRequest{method: "POST", path: "/api/v1/managed-files", body: map[string]any{"path": "/etc/cron.d/fe-new", "content": fileContent}}
			},
			read: func(o feOrg, _ feRequest) string {
				return o.text(`SELECT coalesce((SELECT mode || '|' || owner || '|' || content FROM managed_file WHERE organization_id = $1
					AND path = '/etc/cron.d/fe-new'), 'none')`, o.id)
			},
			check: func(t *testing.T, o feOrg, _ feRequest) {
				if got := o.text("SELECT content FROM managed_file WHERE organization_id = $1 AND path = '/etc/cron.d/fe-new'", o.id); got != fileContent {
					t.Fatalf("stored content %q, want %q", got, fileContent)
				}
			},
		},
		{
			op: "updateManagedFile",
			setup: func(o feOrg) feRequest {
				r := o.e.do(call{method: "POST", path: "/api/v1/managed-files", cookie: o.alice, body: map[string]any{"path": "/etc/cron.d/fe-old", "content": "old\n"}})
				if r.status != http.StatusCreated {
					o.e.t.Fatalf("create file: %d %s", r.status, r.body)
				}
				var f struct {
					ID string `json:"id"`
				}
				r.decode(o.e.t, &f)
				return feRequest{method: "PATCH", path: "/api/v1/managed-files/" + f.ID, pathParams: map[string]string{"id": f.ID},
					body: map[string]any{"content": fileContent, "mode": "0600"}}
			},
			read: func(o feOrg, _ feRequest) string {
				return o.text(`SELECT mode || '|' || content FROM managed_file WHERE organization_id = $1 AND path = '/etc/cron.d/fe-old'`, o.id)
			},
			check: func(t *testing.T, o feOrg, _ feRequest) {
				if got := o.text("SELECT content FROM managed_file WHERE organization_id = $1 AND path = '/etc/cron.d/fe-old'", o.id); got != fileContent {
					t.Fatalf("stored content %q, want %q", got, fileContent)
				}
			},
		},
		{
			op: "updateDMSSettings",
			setup: func(o feOrg) feRequest {
				return feRequest{method: "PUT", path: "/api/v1/settings/dms", body: map[string]any{"enabled": true, "period_days": 30, "warn_days": []int{7, 1}}}
			},
			read: func(o feOrg, _ feRequest) string { return o.get("/api/v1/settings/dms") },
		},
		{
			op: "createSoftwareSource",
			setup: func(o feOrg) feRequest {
				return feRequest{method: "POST", path: "/api/v1/software-sources", body: sourceBody(t)}
			},
			read: func(o feOrg, _ feRequest) string {
				return o.text(`SELECT coalesce((SELECT name || '|' || array_to_string(uris, ',') FROM software_source WHERE organization_id = $1
					AND slug = 'vendor'), 'none')`, o.id)
			},
		},
		{
			op: "updateSoftwareSource",
			setup: func(o feOrg) feRequest {
				r := o.e.do(call{method: "POST", path: "/api/v1/software-sources", cookie: o.alice, body: sourceBody(t)})
				if r.status != http.StatusCreated {
					o.e.t.Fatalf("create source: %d %s", r.status, r.body)
				}
				var s struct {
					ID string `json:"id"`
				}
				r.decode(o.e.t, &s)
				return feRequest{method: "PATCH", path: "/api/v1/software-sources/" + s.ID, pathParams: map[string]string{"id": s.ID},
					body: map[string]any{"name": "Vendor renamed"}}
			},
			read: func(o feOrg, _ feRequest) string {
				return o.text(`SELECT name FROM software_source WHERE organization_id = $1 AND slug = 'vendor'`, o.id)
			},
		},
		{
			op: "updateManagedFileSettings",
			setup: func(o feOrg) feRequest {
				return feRequest{method: "PUT", path: "/api/v1/settings/managed-files", body: map[string]any{"operator_roots": []string{"/opt/fe/"}}}
			},
			read: func(o feOrg, _ feRequest) string { return o.get("/api/v1/settings/managed-files") },
		},
		{
			op: "updateApprovalSettings",
			setup: func(o feOrg) feRequest {
				return feRequest{method: "PUT", path: "/api/v1/settings/approvals", body: map[string]any{"four_eyes_enabled": false}}
			},
			read: func(o feOrg, _ feRequest) string {
				return o.text("SELECT four_eyes_enabled::text FROM organization_approval_settings WHERE organization_id = $1", o.id)
			},
		},
	}
}

// deviceCase is a device state change that activates a pending or quarantined device in a device group with a full
// assignment: the device's users gain root there.
func deviceCase(op, state, verb string) feCase {
	return feCase{
		op: op,
		setup: func(o feOrg) feRequest {
			g := o.deviceGroup("fe-root")
			o.assignment(o.fullProfile(), "global", nil, &g)
			o.user("fe-someone")
			d := o.device("fe-"+state, state, g)
			return feRequest{method: "POST", path: "/api/v1/devices/" + d.String() + verb, pathParams: map[string]string{"id": d.String()}}
		},
		read: func(o feOrg, r feRequest) string {
			return o.text("SELECT state FROM device WHERE id = $1", r.pathParams["id"])
		},
	}
}

func ptr[T any](v T) *T { return &v }

// get is the body of a settings GET without its time of change.
func (o feOrg) get(path string) string {
	o.e.t.Helper()
	r := o.e.do(call{method: "GET", path: path, cookie: o.operator})
	if r.status != http.StatusOK {
		o.e.t.Fatalf("GET %s: %d %s", path, r.status, r.body)
	}
	var v map[string]any
	r.decode(o.e.t, &v)
	delete(v, "updated_at")
	b, _ := json.Marshal(v)
	return string(b)
}

// TestChangeRequestOperations is the first acceptance criterion of PDK-1180 for every operation of the registry: with
// four-eyes on the direct call answers 409 approval_required and changes nothing; a change request for it is accepted;
// its approval executes it under the request's ID and leaves the organization exactly as the direct call does with
// four-eyes off (AUD-15-3).
func TestChangeRequestOperations(t *testing.T) {
	e := newEnv(t)
	cases := feCases(t)
	ops := make([]string, len(cases))
	for i, c := range cases {
		ops[i] = c.op
	}
	if want := admin.RegisteredOperations(); !slices.Equal(slices.Sorted(slices.Values(ops)), want) {
		t.Fatalf("cases %v, registry %v", slices.Sorted(slices.Values(ops)), want)
	}
	for _, c := range cases {
		t.Run(c.op, func(t *testing.T) {
			e.t = t
			e.idp.mu.Lock()
			e.idp.onEnsureGroup = nil
			e.idp.mu.Unlock()

			on := newFEOrg(e)
			r := c.setup(on)
			on.fourEyes(true)
			before := c.read(on, r)
			direct := r.body
			if r.direct != nil {
				direct = r.direct
			}
			res := e.do(call{method: r.method, path: r.path, cookie: on.alice, body: direct})
			if res.status != http.StatusConflict || res.problemCode(t) != "approval_required" {
				t.Fatalf("direct call with four-eyes on: %d %s, want 409 approval_required", res.status, res.body)
			}
			if got := c.read(on, r); got != before {
				t.Fatalf("a refused call changed %q to %q", before, got)
			}

			body := r.body
			if body == nil {
				body = map[string]any{}
			}
			pathParams := r.pathParams
			if pathParams == nil {
				pathParams = map[string]string{}
			}
			res = e.do(call{method: "POST", path: "/api/v1/change-requests", cookie: on.alice, body: map[string]any{
				"operation": c.op, "path_params": pathParams, "body": body, "reason": "needs a second pair of eyes"}})
			if res.status != http.StatusCreated {
				t.Fatalf("change request: %d %s", res.status, res.body)
			}
			var cr struct {
				ID string `json:"id"`
			}
			res.decode(t, &cr)
			res = e.do(call{method: "POST", path: "/api/v1/change-requests/" + cr.ID + "/approve", cookie: on.bob})
			var done struct {
				State           string  `json:"state"`
				ResultCode      *string `json:"result_code"`
				ExecutedEventID *string `json:"executed_event_id"`
			}
			if res.status != http.StatusOK {
				t.Fatalf("approve: %d %s", res.status, res.body)
			}
			if res.decode(t, &done); done.State != "executed" || done.ExecutedEventID == nil {
				t.Fatalf("approved request: %s", res.body)
			}
			if n := e.count(`SELECT count(*) FROM action WHERE id = $1 AND outcome = 'success' AND params->>'change_request_id' = $2`,
				*done.ExecutedEventID, cr.ID); n != 1 {
				t.Fatalf("executed event %s does not name the request", *done.ExecutedEventID)
			}
			approved := c.read(on, r)
			if approved == before {
				t.Fatalf("the approved request changed nothing: %q", approved)
			}
			if c.check != nil {
				c.check(t, on, r)
			}

			off := newFEOrg(e)
			r = c.setup(off)
			if res := e.do(call{method: r.method, path: r.path, cookie: off.alice, body: r.body}); res.status >= 300 {
				t.Fatalf("direct call with four-eyes off: %d %s", res.status, res.body)
			}
			if got := c.read(off, r); got != approved {
				t.Fatalf("approved result %q, direct result with four-eyes off %q", approved, got)
			}
		})
	}
}

// TestChangeRequestEnrollmentToken is plan M21 amendment 2026-12-09 b over the API: with four-eyes on, a token for a
// root-granting device group answers 409 approval_unavailable, stores nothing and records one event; the same token
// without that group is created with its secret; createEnrollmentToken cannot be requested (422).
func TestChangeRequestEnrollmentToken(t *testing.T) {
	e := newEnv(t)
	o := newFEOrg(e)
	g := o.deviceGroup("fe-root")
	o.assignment(o.fullProfile(), "global", nil, &g)
	o.fourEyes(true)
	expires := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	body := map[string]any{"name": "fe-token", "max_uses": 5, "expires_at": expires, "auto_approve": false, "device_group_id": g.String()}
	res := e.do(call{method: "POST", path: "/api/v1/enrollment-tokens", cookie: o.alice, body: body})
	if res.status != http.StatusConflict || res.problemCode(t) != "approval_unavailable" {
		t.Fatalf("token into a root-granting group: %d %s", res.status, res.body)
	}
	if n := e.count("SELECT count(*) FROM enrollment_token WHERE organization_id = $1", o.id); n != 0 {
		t.Fatalf("refused token stored: %d", n)
	}
	if n := e.count("SELECT count(*) FROM action WHERE organization_id = $1 AND code = 'enrollment_token.created' AND error_code = 'approval_unavailable'", o.id); n != 1 {
		t.Fatalf("%d refused token events", n)
	}
	delete(body, "device_group_id")
	res = e.do(call{method: "POST", path: "/api/v1/enrollment-tokens", cookie: o.alice, body: body})
	var created struct {
		Secret string `json:"secret"`
	}
	if res.status != http.StatusCreated {
		t.Fatalf("token without the group: %d %s", res.status, res.body)
	}
	if res.decode(t, &created); created.Secret == "" {
		t.Fatalf("token without the group has no secret: %s", res.body)
	}
	body["device_group_id"] = g.String()
	res = e.do(call{method: "POST", path: "/api/v1/change-requests", cookie: o.alice, body: map[string]any{
		"operation": "createEnrollmentToken", "body": body, "reason": "enroll into root"}})
	if res.status != http.StatusUnprocessableEntity || res.problemCode(t) != "invalid_request" {
		t.Fatalf("change request for createEnrollmentToken: %d %s", res.status, res.body)
	}
}

// TestFourEyesHandOver: with four-eyes on and a full assignment in force, an operator's device hand-over is answered
// 200 like with four-eyes off; it never reaches the gate (plan M20 decision 30, plan M21 decision 36).
func TestFourEyesHandOver(t *testing.T) {
	pool, err := db.NewOrgPool(context.Background(), pgtest.SharedPaddock(t).API, db.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	e := newEnvWith(t, func(d *admin.Deps) { d.Handovers = app.NewDeviceHandovers(d.Runner, pool, newFakeIdP()) })
	o := newFEOrg(e)
	o.assignment(o.fullProfile(), "global", nil, nil)
	u, _ := o.user("fe-heir")
	d := o.device("fe-handed", "active")
	hostname := o.text("SELECT hostname FROM device WHERE id = $1", d)
	o.fourEyes(true)
	res := e.do(call{method: "POST", path: "/api/v1/devices/" + d.String() + "/hand-over", cookie: o.operator, body: map[string]any{
		"new_owner_ids": []string{u.String()}, "reason": "new colleague", "confirm_hostname": hostname}})
	if res.status != http.StatusOK {
		t.Fatalf("hand-over with four-eyes on: %d %s", res.status, res.body)
	}
}
