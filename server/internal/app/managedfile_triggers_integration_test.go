package app_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/domain/changerequest"
	"github.com/phischl/paddock-mdm/server/internal/domain/declarative"
	"github.com/phischl/paddock-mdm/server/internal/domain/managedconfig"
	"github.com/phischl/paddock-mdm/server/internal/platform/db"
	"github.com/phischl/paddock-mdm/server/internal/principal"
	"github.com/phischl/paddock-mdm/server/internal/problem"
	"github.com/phischl/paddock-mdm/server/internal/testsupport/pgtest"
)

// selfSignedPEM returns a PEM CERTIFICATE block of a fresh self-signed CA.
func selfSignedPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "Paddock Test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// TestManagedFileTriggersTier (PDK-1183, ADR 0062 decision 3): a file with triggers or base64 content is sensitive
// even below an operator root: an operator is forbidden, an administrator needs a step-up; the audit event records
// the triggers and the encoding. Changing the triggers of a file that had none follows the same rule.
func TestManagedFileTriggersTier(t *testing.T) {
	h := newWriteHarness(t)
	admin := h.account(t, principal.RoleOrgAdmin, false)
	steppedUp := h.account(t, principal.RoleOrgAdmin, true)
	operator := h.account(t, principal.RoleOrgOperator, true)
	ctx := func(p principal.Principal) context.Context { return principal.With(context.Background(), p) }
	triggers := []string{"dconf_update"}
	withTrigger := app.FileInput{Path: strPtr("/etc/myapp/trigger.conf"), Content: strPtr("x"), Triggers: &triggers}

	got := h.during(t, func() {
		if _, err := h.files.CreateFile(ctx(operator), withTrigger); !errors.Is(err, problem.Forbidden) {
			t.Errorf("operator with a trigger = %v", err)
		}
		if _, err := h.files.CreateFile(ctx(admin), withTrigger); !errors.Is(err, problem.StepUpRequired) {
			t.Errorf("admin without step-up = %v", err)
		}
	})
	if strings.Join(got, ",") != "managed_file.created:denied:forbidden,managed_file.created:denied:step_up_required" {
		t.Fatalf("actions %v", got)
	}
	f, err := h.files.CreateFile(ctx(steppedUp), withTrigger)
	if err != nil {
		t.Fatalf("stepped-up admin = %v", err)
	}
	if !slices.Equal(f.Triggers, triggers) || f.ContentEncoding != managedconfig.EncodingText || f.SensitiveConfirmedAt == nil {
		t.Fatalf("stored %+v", f)
	}
	ev := h.lastEvent(t)
	if ev["tier"] != "sensitive" || ev["content_encoding"] != "text" || fmt.Sprint(ev["triggers"]) != "[dconf_update]" {
		t.Fatalf("event params %+v", ev)
	}

	b64 := managedconfig.EncodingBase64
	binary := app.FileInput{Path: strPtr("/etc/myapp/blob.bin"), Content: strPtr("AAEC"), ContentEncoding: &b64}
	if _, err := h.files.CreateFile(ctx(operator), binary); !errors.Is(err, problem.Forbidden) {
		t.Fatalf("operator with base64 = %v", err)
	}
	if _, err := h.files.CreateFile(ctx(steppedUp), binary); err != nil {
		t.Fatalf("stepped-up admin with base64 = %v", err)
	}

	plain, err := h.files.CreateFile(ctx(operator), app.FileInput{Path: strPtr("/etc/myapp/plain.conf"), Content: strPtr("a")})
	if err != nil {
		t.Fatalf("operator plain file = %v", err)
	}
	restart := []string{"restart_unit:myapp.service"}
	if _, err := h.files.UpdateFile(ctx(operator), plain.ID, app.FileInput{Triggers: &restart}); !errors.Is(err, problem.Forbidden) {
		t.Fatalf("operator adding a trigger = %v", err)
	}
	if _, err := h.files.UpdateFile(ctx(operator), f.ID, app.FileInput{Triggers: &[]string{}}); !errors.Is(err, problem.Forbidden) {
		t.Fatalf("operator removing the trigger of a sensitive file = %v", err)
	}
	if u, err := h.files.UpdateFile(ctx(steppedUp), plain.ID, app.FileInput{Triggers: &restart}); err != nil || !slices.Equal(u.Triggers, restart) {
		t.Fatalf("admin adding a trigger = %+v, %v", u.Triggers, err)
	}
}

// TestManagedFileContentRules (PDK-1183, plan M22 decision 5): invalid triggers, oversized or malformed base64 and
// non-PEM content below the CA root are 422; a valid CA file is created; the 33rd base64 file is 409 limit_reached,
// also through an update that switches a text file to base64.
func TestManagedFileContentRules(t *testing.T) {
	h := newWriteHarness(t)
	ctx := principal.With(context.Background(), h.account(t, principal.RoleOrgAdmin, true))
	b64 := managedconfig.EncodingBase64
	unprocessable := func(name string, in app.FileInput) {
		t.Helper()
		_, err := h.files.CreateFile(ctx, in)
		if !errors.Is(err, problem.InvalidRequestUnprocessed) || problem.From(err).Status != 422 {
			t.Errorf("%s = %v, want 422 invalid_request", name, err)
		}
	}
	over := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xaa}, managedconfig.MaxBase64Bytes+1))
	unprocessable("512 KiB + 1", app.FileInput{Path: strPtr("/opt/myapp/big.bin"), Content: &over, ContentEncoding: &b64})
	unprocessable("not base64", app.FileInput{Path: strPtr("/opt/myapp/bad.bin"), Content: strPtr("%%%"), ContentEncoding: &b64})
	for _, tr := range [][]string{{"reboot"}, {"restart_unit:paddock-supervisor.service"}, {"dconf_update", "dconf_update"},
		{"dconf_update", "systemd_daemon_reload", "update_ca_certificates", "reload_unit:a.service", "reload_unit:b.service"}} {
		unprocessable(fmt.Sprint(tr), app.FileInput{Path: strPtr("/opt/myapp/t.conf"), Content: strPtr("x"), Triggers: &tr})
	}
	encoding := "hex"
	unprocessable("unknown encoding", app.FileInput{Path: strPtr("/opt/myapp/e.conf"), Content: strPtr("00"), ContentEncoding: &encoding})
	ca := "/usr/local/share/ca-certificates/paddock/corp.crt"
	unprocessable("non-PEM CA", app.FileInput{Path: &ca, Content: strPtr("not a certificate\n")})
	unprocessable("CA owned by another user", app.FileInput{Path: &ca, Content: strPtr(selfSignedPEM(t)), Owner: strPtr("app")})
	if _, err := h.files.CreateFile(ctx, app.FileInput{Path: &ca, Content: strPtr("x"), Mode: strPtr("0600")}); !errors.Is(err, problem.PathNotAllowed) {
		t.Errorf("CA with mode 0600 = %v", err)
	}
	if _, err := h.files.CreateFile(ctx, app.FileInput{Path: strPtr("/usr/local/share/ca-certificates/paddock/net-x.crt"), Content: strPtr(selfSignedPEM(t))}); !errors.Is(err, problem.PathNotAllowed) {
		t.Errorf("reserved net- CA = %v", err)
	}
	pemCA := selfSignedPEM(t) + selfSignedPEM(t)
	update := []string{"update_ca_certificates"}
	created, err := h.files.CreateFile(ctx, app.FileInput{Path: &ca, Content: &pemCA, Triggers: &update})
	if err != nil {
		t.Fatalf("valid CA file = %v", err)
	}
	if ev := h.lastEvent(t); ev["tier"] != "sensitive" {
		t.Fatalf("CA event %+v", ev)
	}
	if _, err := h.files.UpdateFile(ctx, created.ID, app.FileInput{Content: strPtr("garbage")}); !errors.Is(err, problem.InvalidRequestUnprocessed) {
		t.Errorf("CA update to non-PEM = %v", err)
	}

	limit := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, managedconfig.MaxBase64Bytes))
	if _, err := h.files.CreateFile(ctx, app.FileInput{Path: strPtr("/opt/myapp/b0.bin"), Content: &limit, ContentEncoding: &b64}); err != nil {
		t.Fatalf("512 KiB base64 = %v", err)
	}
	for i := 1; i < managedconfig.MaxBase64Files; i++ {
		if _, err := h.files.CreateFile(ctx, app.FileInput{Path: strPtr(fmt.Sprintf("/opt/myapp/b%d.bin", i)), Content: strPtr("AA=="), ContentEncoding: &b64}); err != nil {
			t.Fatalf("base64 file %d = %v", i, err)
		}
	}
	var err33 error
	got := h.during(t, func() {
		_, err33 = h.files.CreateFile(ctx, app.FileInput{Path: strPtr("/opt/myapp/b32.bin"), Content: strPtr("AA=="), ContentEncoding: &b64})
	})
	if !errors.Is(err33, problem.LimitReached) || problem.From(err33).Status != 409 ||
		!slices.Equal(got, []string{"managed_file.created:failure:limit_reached"}) {
		t.Fatalf("33rd base64 file = %v, actions %v", err33, got)
	}
	text, err := h.files.CreateFile(ctx, app.FileInput{Path: strPtr("/opt/myapp/text.conf"), Content: strPtr("x")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.files.UpdateFile(ctx, text.ID, app.FileInput{Content: strPtr("AA=="), ContentEncoding: &b64}); !errors.Is(err, problem.LimitReached) {
		t.Fatalf("switch to base64 at the limit = %v", err)
	}
	if n := h.count(t, "SELECT count(*) FROM managed_file WHERE content_encoding = 'base64' AND organization_id = $1", h.org); n != managedconfig.MaxBase64Files {
		t.Fatalf("base64 files %d", n)
	}
}

// TestManagedFileRevertTriggers (PDK-1183, plan M22 decision 6): the change-set before-state carries
// content_encoding and triggers, and a revert restores both.
func TestManagedFileRevertTriggers(t *testing.T) {
	h := newWriteHarness(t)
	steppedUp := h.account(t, principal.RoleOrgAdmin, true)
	ctx := principal.With(context.Background(), steppedUp)
	b64 := managedconfig.EncodingBase64
	triggers := []string{"restart_unit:myapp.service", "systemd_daemon_reload"}
	path := "/etc/myapp/revert.bin"
	if _, err := h.files.CreateFile(ctx, app.FileInput{Path: &path, Content: strPtr("AAEC"), ContentEncoding: &b64, Triggers: &triggers}); err != nil {
		t.Fatal(err)
	}
	doc := h.export(t, steppedUp)
	for i, f := range *doc.ManagedFiles {
		if f.Path == path {
			if f.ContentEncoding != b64 || !slices.Equal(f.Triggers, triggers) {
				t.Fatalf("exported %+v", f)
			}
			(*doc.ManagedFiles)[i].Content, (*doc.ManagedFiles)[i].ContentEncoding, (*doc.ManagedFiles)[i].Triggers = "plain", "text", []string{}
		}
	}
	original, _, err := h.config.Apply(ctx, raw(t, doc), "")
	if err != nil {
		t.Fatal(err)
	}
	var before declarative.ManagedFile
	if err := json.Unmarshal(h.lastChangeSet(t).before[declarative.SectionManagedFiles][declarative.ManagedFile{Path: path}.Key().String()], &before); err != nil ||
		before.ContentEncoding != b64 || !slices.Equal(before.Triggers, triggers) {
		t.Fatalf("before-state %+v, %v", before, err)
	}
	var encoding string
	var stored []string
	read := func() {
		t.Helper()
		if err := h.super.QueryRow(context.Background(), "SELECT content_encoding, triggers FROM managed_file WHERE organization_id = $1 AND path = $2",
			h.org, path).Scan(&encoding, &stored); err != nil {
			t.Fatal(err)
		}
	}
	read()
	if encoding != "text" || len(stored) != 0 {
		t.Fatalf("after apply %s %v", encoding, stored)
	}
	plan, err := revertPlan(ctx, h, original)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.config.Revert(ctx, original, plan.SHA256(), app.RevertOptions{}); err != nil {
		t.Fatalf("revert = %v", err)
	}
	read()
	if encoding != "base64" || !slices.Equal(stored, triggers) {
		t.Fatalf("after revert %s %v", encoding, stored)
	}
}

// TestEffectiveConfigGatesTriggerFiles (PDK-1183 review 1): the effective configuration of a device leaves out the
// files its agent before 0.1.0-alpha.13 does not get (managedconfig.GateFiles), as the compiler does; a current
// agent, a development build and a device that never checked in see every file.
func TestEffectiveConfigGatesTriggerFiles(t *testing.T) {
	h := newPrivilegesHarness(t)
	pool, err := db.NewOrgPool(context.Background(), pgtest.SharedPaddock(t).API, db.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	devices := app.NewDevices(h.runner, pool, nil)
	ctx := principal.With(context.Background(), h.account(t, principal.RoleOrgAuditor, false))
	if _, err := h.super.Exec(context.Background(), `INSERT INTO managed_file (id, organization_id, path, mode, content, triggers) VALUES
		(gen_random_uuid(), $1, '/etc/acme/plain.conf', '0644', 'x', '{}'),
		(gen_random_uuid(), $1, '/etc/acme/hook.conf', '0644', 'y', '{systemd_daemon_reload}')`, h.org); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		version string // "" = no check-in yet
		want    int
	}{{"0.1.0-alpha.12", 1}, {"0.1.0-alpha.13", 2}, {"0.0.0-dev", 2}, {"", 2}} {
		device := uuid.Must(uuid.NewV7())
		if _, err := h.super.Exec(context.Background(), "INSERT INTO device (id, organization_id, hostname, state) VALUES ($1, $2, 'h', 'active')",
			device, h.org); err != nil {
			t.Fatal(err)
		}
		if tc.version != "" {
			if _, err := h.super.Exec(context.Background(), "INSERT INTO device_status (device_id, organization_id, agent_version) VALUES ($1, $2, $3)",
				device, h.org, tc.version); err != nil {
				t.Fatal(err)
			}
		}
		cfg, err := devices.EffectiveConfig(ctx, device)
		if err != nil {
			t.Fatal(err)
		}
		files := 0
		for _, r := range cfg.Resources {
			if strings.HasPrefix(r.ID, "file:") {
				files++
			}
		}
		if len(cfg.Files) != tc.want || files != tc.want {
			t.Errorf("agent %q: files %d, resources %d, want %d", tc.version, len(cfg.Files), files, tc.want)
		}
	}
}

// capDetail is the detail of plan M22 decision 65.
const capDetail = "the managed files with base64 content of an organization decode to at most 4 MiB in total"

// base64Of returns the standard base64 of n bytes.
func base64Of(n int) *string {
	s := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x5a}, n))
	return &s
}

// isCapRefusal reports a 409 limit_reached with the detail of decision 65, also behind a document path prefix.
func isCapRefusal(err error) bool {
	return errors.Is(err, problem.LimitReached) && strings.HasSuffix(problem.From(err).Detail, capDetail)
}

// TestManagedFileBase64OrgCap (PDK-1183, plan M22 decision 65): an organization's base64 files decode to at most
// 4 MiB in total. Exactly 4 MiB is accepted, one byte more is 409 limit_reached on create, on an update that grows a
// file or turns text into base64, on a declarative apply and on the revert of a change set that restores a file.
func TestManagedFileBase64OrgCap(t *testing.T) {
	h := newWriteHarness(t)
	admin := h.account(t, principal.RoleOrgAdmin, true)
	ctx := principal.With(context.Background(), admin)
	b64 := managedconfig.EncodingBase64
	create := func(path string, size int) (app.FileInput, error) {
		in := app.FileInput{Path: strPtr(path), Content: base64Of(size), ContentEncoding: &b64}
		_, err := h.files.CreateFile(ctx, in)
		return in, err
	}
	for i := range managedconfig.MaxBase64BytesPerOrg / managedconfig.MaxBase64Bytes {
		if _, err := create(fmt.Sprintf("/opt/myapp/cap-%d.bin", i), managedconfig.MaxBase64Bytes); err != nil {
			t.Fatalf("file %d up to exactly 4 MiB = %v", i, err)
		}
	}
	got := h.during(t, func() {
		if _, err := create("/opt/myapp/over.bin", 1); !isCapRefusal(err) {
			t.Errorf("one byte above 4 MiB = %v", err)
		}
	})
	if !slices.Equal(got, []string{"managed_file.created:failure:limit_reached"}) {
		t.Fatalf("actions %v", got)
	}

	// Shrink one file by a byte; then a one-byte file reaches exactly 4 MiB again.
	var last uuid.UUID
	if err := h.super.QueryRow(context.Background(), "SELECT id FROM managed_file WHERE organization_id = $1 AND path = '/opt/myapp/cap-7.bin'", h.org).Scan(&last); err != nil {
		t.Fatal(err)
	}
	if _, err := h.files.UpdateFile(ctx, last, app.FileInput{Content: base64Of(managedconfig.MaxBase64Bytes - 1)}); err != nil {
		t.Fatalf("shrink = %v", err)
	}
	if _, err := create("/opt/myapp/one.bin", 1); err != nil {
		t.Fatalf("one byte up to exactly 4 MiB = %v", err)
	}
	var one uuid.UUID
	if err := h.super.QueryRow(context.Background(), "SELECT id FROM managed_file WHERE organization_id = $1 AND path = '/opt/myapp/one.bin'", h.org).Scan(&one); err != nil {
		t.Fatal(err)
	}
	if _, err := h.files.UpdateFile(ctx, one, app.FileInput{Content: base64Of(2)}); !isCapRefusal(err) {
		t.Errorf("growth above 4 MiB = %v", err)
	}
	text, err := h.files.CreateFile(ctx, app.FileInput{Path: strPtr("/opt/myapp/text.conf"), Content: strPtr("x")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.files.UpdateFile(ctx, text.ID, app.FileInput{Content: base64Of(1), ContentEncoding: &b64}); !isCapRefusal(err) {
		t.Errorf("text to base64 above 4 MiB = %v", err)
	}

	// A declarative document is bounded at 1 MiB and must carry every managed file, so it cannot reach the cap; the
	// apply's call of the same check is covered by TestManagedFileBase64LimitDeclarative.

	// Delete the one-byte file, fill its place, then revert the deletion: the restored file would exceed the cap.
	if err := h.files.DeleteFile(ctx, one); err != nil {
		t.Fatal(err)
	}
	deletion := h.lastChangeSet(t).id
	if _, err := create("/opt/myapp/again.bin", 1); err != nil {
		t.Fatalf("refill = %v", err)
	}
	// The dry run executes the inverse plan in a rolled-back transaction, so it already meets the cap.
	if _, err := revertPlan(ctx, h, deletion); !isCapRefusal(err) {
		t.Errorf("revert above 4 MiB = %v", err)
	}
	if n := h.count(t, `SELECT coalesce(sum(octet_length(content) / 4 * 3 - (octet_length(content) - octet_length(rtrim(content, '=')))), 0)
		FROM managed_file WHERE organization_id = $1 AND content_encoding = 'base64'`, h.org); n != managedconfig.MaxBase64BytesPerOrg {
		t.Fatalf("stored base64 bytes %d, want exactly 4 MiB", n)
	}
}

// fileCreateOperation is the registry entry createManagedFile of the admin API, rebuilt on the use case.
type fileCreateOperation struct {
	files *app.ManagedConfig
	in    app.FileInput
}

func (fileCreateOperation) Fingerprint(context.Context) (string, error) { return "", nil }

func (o fileCreateOperation) Execute(ctx context.Context) error {
	_, err := o.files.CreateFile(ctx, o.in)
	return err
}

// TestManagedFileBase64CapChangeRequest (PDK-1183, plan M22 decision 65): a change request that creates a base64 file
// is checked against the 4 MiB organization total when it is executed: approved at the cap, it fails with
// limit_reached and stores nothing.
func TestManagedFileBase64CapChangeRequest(t *testing.T) {
	w := newFourEyesWorld(t)
	b64 := managedconfig.EncodingBase64
	for i := range managedconfig.MaxBase64BytesPerOrg / managedconfig.MaxBase64Bytes {
		if _, err := w.files.CreateFile(w.ctx(w.alice), app.FileInput{Path: strPtr(fmt.Sprintf("/opt/myapp/cr-%d.bin", i)),
			Content: base64Of(managedconfig.MaxBase64Bytes), ContentEncoding: &b64}); err != nil {
			t.Fatal(err)
		}
	}
	w.setFourEyes(t, true)
	in := app.FileInput{Path: strPtr("/opt/myapp/cr-over.bin"), Content: base64Of(1), ContentEncoding: &b64}
	resolve := func(string, map[string]string, json.RawMessage) (app.ChangeOperation, error) {
		return fileCreateOperation{files: w.files, in: in}, nil
	}
	r, err := w.requests.Create(w.ctx(w.alice), app.ChangeRequestInput{Operation: "createManagedFile",
		Body: json.RawMessage(`{"path":"/opt/myapp/cr-over.bin","content":"Wg==","content_encoding":"base64"}`), Reason: "binary blob"}, resolve)
	if err != nil {
		t.Fatal(err)
	}
	out, err := w.requests.Approve(w.ctx(w.bob), r.ID, resolve)
	if err != nil {
		t.Fatalf("approve = %v", err)
	}
	if out.State != changerequest.StateFailed || out.ResultCode == nil || *out.ResultCode != "limit_reached" {
		t.Fatalf("request state %s, result %v, want failed with limit_reached", out.State, out.ResultCode)
	}
	if n := w.count(t, "SELECT count(*) FROM managed_file WHERE organization_id = $1 AND path = '/opt/myapp/cr-over.bin'", w.org); n != 0 {
		t.Fatalf("file stored after the refused execution: %d", n)
	}
}

// TestManagedFileBase64LimitDeclarative (PDK-1183, plan M22 decisions 5 and 65): a declarative apply runs the base64
// limits of the per-resource use cases (requireBase64Slot); a document is bounded at 1 MiB, so it meets the count
// limit, not the 4 MiB total.
func TestManagedFileBase64LimitDeclarative(t *testing.T) {
	h := newWriteHarness(t)
	admin := h.account(t, principal.RoleOrgAdmin, true)
	ctx := principal.With(context.Background(), admin)
	doc := h.export(t, admin)
	for i := range managedconfig.MaxBase64Files + 1 {
		*doc.ManagedFiles = append(*doc.ManagedFiles, declarative.ManagedFile{Path: fmt.Sprintf("/opt/myapp/doc-%02d.bin", i),
			Mode: "0644", Owner: "root", Group: "root", Content: *base64Of(1), ContentEncoding: managedconfig.EncodingBase64})
	}
	_, _, err := h.config.Apply(ctx, raw(t, doc), "")
	if !errors.Is(err, problem.LimitReached) || !strings.HasPrefix(problem.From(err).Detail, "/managed_files/") {
		t.Fatalf("declarative apply of a 33rd base64 file = %v", err)
	}
	if n := h.count(t, "SELECT count(*) FROM managed_file WHERE organization_id = $1 AND content_encoding = 'base64'", h.org); n != 0 {
		t.Fatalf("%d base64 files stored by the refused apply", n)
	}
}
