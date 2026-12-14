package app_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/pkg/command"
	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/platform/db"
	"github.com/phischl/paddock-mdm/server/internal/platform/httpx"
	"github.com/phischl/paddock-mdm/server/internal/principal"
	"github.com/phischl/paddock-mdm/server/internal/problem"
	"github.com/phischl/paddock-mdm/server/internal/testsupport/pgtest"
)

func workerCommands(t *testing.T) *app.DeviceCommands {
	t.Helper()
	worker, err := db.NewOrgPool(context.Background(), pgtest.SharedPaddock(t).Worker, db.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(worker.Close)
	return app.NewDeviceCommands(app.NewActionRunner(worker, nil, httpx.RequestID), worker)
}

func systemIn(org uuid.UUID) context.Context {
	return httpx.WithRequestID(principal.With(context.Background(), principal.Principal{Kind: principal.KindSystem, Display: "worker",
		OrganizationID: org}), uuid.NewString())
}

// TestReleaseFile (plan M20 decisions 35–37, §8): an uninstall with delivery release_file carries delivery in its
// command params and on device.uninstall_requested; an online one keeps its params unchanged. The envelope the worker
// stores is downloadable only by an organization administrator after a step-up (never by an operator, an API token or
// another organization), every download is audited and counted, a download before the envelope exists or after the
// command ended is invalid_state, and the worker deletes the file once the request is cancelled.
func TestReleaseFile(t *testing.T) {
	w := newUninstallWorld(t)
	cmds := workerCommands(t)
	admin := w.as(w.org, principal.RoleOrgAdmin, true)

	online, onlineHost := w.newDevice(t, w.org, "active")
	in := app.UninstallInput{Mode: "leave", ConfirmHostname: onlineHost, Reason: "returned laptop"}
	dev, err := w.uninstalls.Request(admin, online, in)
	if err != nil {
		t.Fatal(err)
	}
	if n := w.count(t, "SELECT count(*) FROM device_command WHERE id = $1 AND params = '{\"mode\": \"leave\"}'::jsonb",
		dev.UninstallCommandID.UUID); n != 1 {
		t.Fatal("an online uninstall carries delivery in its params")
	}
	if _, err := w.uninstalls.DownloadReleaseFile(admin, online); !errors.Is(err, problem.InvalidState) {
		t.Fatalf("online uninstall: %v", err)
	}
	if _, err := w.uninstalls.Request(admin, w.device, app.UninstallInput{Mode: "leave", ConfirmHostname: w.hostname,
		Reason: "sold", Delivery: "usb"}); !errors.Is(err, problem.InvalidRequestUnprocessed) {
		t.Fatalf("unknown delivery: %v", err)
	}

	in = w.leave()
	in.Delivery = command.DeliveryReleaseFile
	dev, err = w.uninstalls.Request(admin, w.device, in)
	if err != nil {
		t.Fatal(err)
	}
	cmdID := dev.UninstallCommandID.UUID
	if params, _ := w.event(t, "device.uninstall_requested"); params["delivery"] != command.DeliveryReleaseFile {
		t.Fatalf("audit params %v", params)
	}
	cmd, err := cmds.Get(systemIn(w.org), cmdID)
	if err != nil || !app.ReleaseFileDelivery(cmd) {
		t.Fatalf("command %+v %v", cmd, err)
	}
	if _, err := w.uninstalls.DownloadReleaseFile(admin, w.device); !errors.Is(err, problem.InvalidState) {
		t.Fatalf("before the worker stored the envelope: %v", err)
	}
	if params, outcome := w.event(t, "device.release_file_downloaded"); outcome != "failure" || params["command_id"] != cmdID.String() {
		t.Fatalf("refused download recorded as %s %v", outcome, params)
	}

	envelope := []byte(`{"payloadType":"application/vnd.paddock.command.v1+json"}`)
	for range 2 {
		if err := cmds.StoreReleaseFile(systemIn(w.org), cmd, envelope); err != nil {
			t.Fatal(err)
		}
	}
	if err := cmds.StoreReleaseFile(systemIn(w.org), cmd, []byte("other")); err != nil {
		t.Fatal(err)
	}

	if _, err := w.uninstalls.DownloadReleaseFile(w.as(w.org, principal.RoleOrgAdmin, false), w.device); !errors.Is(err, problem.StepUpRequired) {
		t.Fatalf("without a step-up: %v", err)
	}
	if _, err := w.uninstalls.DownloadReleaseFile(w.as(w.org, principal.RoleOrgOperator, true), w.device); !errors.Is(err, problem.Forbidden) {
		t.Fatalf("operator: %v", err)
	}
	token := principal.Principal{Kind: principal.KindAdmin, ID: uuid.Must(uuid.NewV7()), Display: "ci", Role: principal.RoleOrgAdmin,
		OrganizationID: w.org, APITokenID: uuid.Must(uuid.NewV7()), APITokenName: "ci", StepUpAt: time.Now()}
	if _, err := w.uninstalls.DownloadReleaseFile(httpx.WithRequestID(principal.With(context.Background(), token), uuid.NewString()),
		w.device); !errors.Is(err, problem.StepUpRequired) {
		t.Fatalf("API token: %v", err)
	}
	other := w.otherOrg(t)
	if _, err := w.uninstalls.DownloadReleaseFile(w.as(other, principal.RoleOrgAdmin, true), w.device); !errors.Is(err, problem.NotFound) {
		t.Fatalf("other organization: %v", err)
	}

	f, err := w.uninstalls.DownloadReleaseFile(admin, w.device)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(f.Envelope, envelope) || f.DeviceID != w.device || f.Hostname != w.hostname || !f.ExpiresAt.Equal(cmd.ExpiresAt) {
		t.Fatalf("release file %+v", f)
	}
	params, outcome := w.event(t, "device.release_file_downloaded")
	if outcome != "success" || params["command_id"] != cmdID.String() || params["expires_at"] != cmd.ExpiresAt.UTC().Format(time.RFC3339) ||
		params["hostname"] != w.hostname {
		t.Fatalf("download recorded as %s %v", outcome, params)
	}
	if raw, _ := json.Marshal(params); bytes.Contains(raw, []byte("payloadType")) {
		t.Fatalf("the envelope is in the audit params: %s", raw)
	}
	if _, err := w.uninstalls.DownloadReleaseFile(admin, w.device); err != nil {
		t.Fatal(err)
	}
	if n := w.count(t, "SELECT downloads FROM device_release_file WHERE command_id = $1 AND last_downloaded_at IS NOT NULL", cmdID); n != 2 {
		t.Fatalf("%d downloads counted", n)
	}

	if _, err := w.uninstalls.Cancel(admin, w.device); err != nil {
		t.Fatal(err)
	}
	n, err := cmds.DeleteEndedReleaseFiles(systemIn(w.org))
	if err != nil || n != 1 {
		t.Fatalf("deleted %d: %v", n, err)
	}
	if n := w.count(t, "SELECT count(*) FROM device_release_file WHERE command_id = $1", cmdID); n != 0 {
		t.Fatal("the release file outlived the cancelled request")
	}
	if _, err := w.uninstalls.DownloadReleaseFile(admin, w.device); !errors.Is(err, problem.InvalidState) {
		t.Fatalf("after the cancel: %v", err)
	}
}

// TestReleaseFileEndsWithTheCommand: a stored file stays while its command is open and leaves once the command
// expired; a file of another organization is invisible to the sweep of this one (RLS).
func TestReleaseFileEndsWithTheCommand(t *testing.T) {
	w := newUninstallWorld(t)
	cmds := workerCommands(t)
	in := w.leave()
	in.Delivery = command.DeliveryReleaseFile
	dev, err := w.uninstalls.Request(w.as(w.org, principal.RoleOrgAdmin, true), w.device, in)
	if err != nil {
		t.Fatal(err)
	}
	cmd, err := cmds.Get(systemIn(w.org), dev.UninstallCommandID.UUID)
	if err != nil {
		t.Fatal(err)
	}
	if err := cmds.StoreReleaseFile(systemIn(w.org), cmd, []byte("env")); err != nil {
		t.Fatal(err)
	}
	if n, err := cmds.DeleteEndedReleaseFiles(systemIn(w.org)); err != nil || n != 0 {
		t.Fatalf("open command: deleted %d, %v", n, err)
	}
	w.exec(t, "UPDATE device_command SET status = 'expired', finished_at = now() WHERE id = $1", cmd.ID)
	if n, err := cmds.DeleteEndedReleaseFiles(systemIn(w.otherOrg(t))); err != nil || n != 0 {
		t.Fatalf("other organization: deleted %d, %v", n, err)
	}
	if n, err := cmds.DeleteEndedReleaseFiles(systemIn(w.org)); err != nil || n != 1 {
		t.Fatalf("expired command: deleted %d, %v", n, err)
	}
}
