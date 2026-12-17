package acceptance

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/phischl/paddock-mdm/pkg/bundle"
	"github.com/phischl/paddock-mdm/pkg/protocol"
	"github.com/phischl/paddock-mdm/test/acceptance/devicesim"
	"github.com/phischl/paddock-mdm/test/acceptance/internal/env"
	"github.com/phischl/paddock-mdm/test/acceptance/internal/stack"
)

// isolationWorld holds the sessions and the globex resources of the isolation gate.
type isolationWorld struct {
	// top is the gate's test: globex resources live until it ends, also those its subtests create.
	top          *testing.T
	alice, carol *env.Portal
	globexIDs    []string // every ID of globex the acme session must never see
	// ownActors are the actor ids of the acme administrators and API tokens this gate sends globex IDs with; their
	// failed or denied attempts are acme's own records of those requests (withoutOwnFailedAttempts).
	ownActors    []string
	globexGroups []string
	// Globex device control plane resources (seedGlobexDevices).
	globexToken, globexDevice, globexFile, globexUnit, globexDeviceGroup string
	// globexSim is the simulated agent of globexDevice.
	globexSim *devicesim.Device
	// globexSnapshotHash is the metrics hash of a compliance snapshot of globex (seedGlobexSnapshotHash).
	globexSnapshotHash string
	// globexLogin is the user name of the session start globexSim reported (seedGlobexLogin).
	globexLogin string
	// globexEnrollment is the enrollment configuration of globexToken.
	globexEnrollment protocol.EnrollmentConfig
	// Globex identity resources (seedGlobexIdentity).
	globexUser, globexUserGroup, globexProfile, globexAssignment string
	// globexOffboarding is an offboarding of globexUser (seedGlobexIdentity).
	globexOffboarding string
	// globexUpstream is the Authentik pk of an upstream group whose only member is a globex user (seedGlobexUpstream).
	globexUpstream string
	// globexRevocation is a Destroy request of globexDevice that waits for its approval (seedGlobexDevices).
	globexRevocation string
	// globexChangeRequest is an open four-eyes change request of globex (seedGlobexChangeRequest).
	globexChangeRequest string
	// globexCfgItem is a configuration secret of globex (seedGlobexConfigSecret).
	globexCfgItem string
	// Globex network profiles (seedGlobexNetwork).
	globexNetworkCA, globexWiFi, globexWireGuard string
	// globexCVE is a vulnerability found on globexDevice only (seedGlobexDevices).
	globexCVE string
	// globexHold is a package hold of globexDeviceGroup (seedGlobexDevices).
	globexHold string
	// globexAPIToken is an API token of globex (seedGlobexDevices).
	globexAPIToken string
	// globexDestination is a notification destination of globex (seedGlobexNotification).
	globexDestination string
	// globexSource is a software source of globex (seedGlobexSoftwareSource).
	globexSource string
	// globexEntry is a catalog entry of globex and globexSoftwareAssignment its organization-wide assignment
	// (seedGlobexSoftwareCatalog).
	globexEntry, globexSoftwareAssignment string
	// globexSoftwareUser is a globex user that globexEntry is offered to (seedGlobexUserSoftware).
	globexSoftwareUser string
	// globexRequestGroup is a globex device group with a maintenance window and globexRequestDevice its device, and
	// globexSoftwareRequest an open software request of that device (seedGlobexSoftwareRequest).
	globexRequestGroup, globexRequestDevice, globexSoftwareRequest string
	// globexPackage is a package stored in globex's Paddock repository (seedGlobexSoftwarePackage).
	globexPackage string
	// globexChangeSet is a change set of globex (seedGlobexChangeSet).
	globexChangeSet string
	// globexRollout is a completed configuration rollout of globex (seedGlobexRollout).
	globexRollout string
	// globexResource is a failed resource of globexDevice's apply status (seedGlobexConfigStatus).
	globexResource string
	// globexBundleVersion is a bundle version of globexDevice with at least two digits (seedGlobexBundleVersion).
	globexBundleVersion int64
	// globexFinding is the open tamper finding of globexDevice (seedGlobexFinding).
	globexFinding string
	// globexExport is an evidence export of globex (seedGlobexExport).
	globexExport string
	// globexDiagnostics is a diagnostics bundle of globexDevice (seedGlobexDiagnostics).
	globexDiagnostics string
	// globexHandoverDevice is a globex device of its own with one hand-over (seedGlobexHandover): globexDevice has a
	// pending destroy, which refuses a hand-over.
	globexHandoverDevice string
	// globexHandover is the hand-over of globexHandoverDevice.
	globexHandover string
	// globexPeerDevice is the peer of globexWireGuard (seedGlobexWireGuardPeer).
	globexPeerDevice string
}

// seedGlobexHandover enrolls a further globex device and hands it over to globexUser as carol, so a device's hand-over
// list has globex data to find. Both switches are off, so the hand-over queues no command and moves no assignment.
func seedGlobexHandover(t *testing.T, w *isolationWorld) {
	t.Helper()
	hostname := "globex-iso-handover-" + uniqueSuffix()
	dev, s := enroll(t, w.globexEnrollment, hostname)
	if s.Status != "active" {
		t.Fatalf("globex hand-over device enrollment %+v", s)
	}
	w.globexHandoverDevice = dev.DeviceID
	w.globexIDs = append(w.globexIDs, w.globexHandoverDevice)
	res := call(t, w.carol, http.MethodPost, "/api/v1/devices/"+dev.DeviceID+"/hand-over", map[string]any{
		"new_owner_ids": []string{w.globexUser}, "reason": "globex isolation hand-over", "confirm_hostname": hostname,
		"move_login_assignments": false, "rotate_local_admin": false,
	})
	expectStatus(t, res, http.StatusOK, "")
	var out struct {
		ID string `json:"id"`
	}
	if err := res.JSON(&out); err != nil || out.ID == "" {
		t.Fatalf("globex hand-over %s: %v", res.Body, err)
	}
	w.globexHandover = out.ID
	w.globexIDs = append(w.globexIDs, w.globexHandover)
}

// seedGlobexDiagnostics requests a diagnostics bundle of globexDevice as carol once and adds its ID to the globex IDs.
// The bundle stays requested: the simulated agent never answers it, and a requested bundle ends with its command
// after an hour, not with the development retention.
func seedGlobexDiagnostics(t *testing.T, w *isolationWorld) {
	t.Helper()
	if w.globexDiagnostics != "" {
		return
	}
	res := requestDiagnostics(t, w.carol, w.globexDevice, "globex-iso diagnostics")
	expectStatus(t, res, http.StatusAccepted, "")
	w.globexDiagnostics = responseID(t, res).String()
	w.globexIDs = append(w.globexIDs, w.globexDiagnostics)
}

// diagnosticsFixture is an item fixture of globex's diagnostics bundle below /api/v1/diagnostics/{id}.
func diagnosticsFixture(suffix string) isolationFixture {
	return isolationFixture{kind: isoItem, request: func(t *testing.T, w *isolationWorld) (string, any) {
		seedGlobexDiagnostics(t, w)
		return "/api/v1/diagnostics/" + w.globexDiagnostics + suffix, nil
	}}
}

// seedGlobexFinding reports an unexpected sudoers file of globexDevice as event 1 (seedGlobexConfigStatus continues with 2, seedGlobexLogin with 3) and
// waits until carol sees the finding the worker opens from it.
func seedGlobexFinding(t *testing.T, w *isolationWorld) {
	t.Helper()
	sendSudoersEvent(t, w.globexSim, 1, "globex-iso-evil-"+uniqueSuffix())
	f := tamperFindingOf(t, w.carol, w.globexDevice, 1)
	w.globexFinding = f.ID
	w.globexIDs = append(w.globexIDs, f.ID)
}

// seedGlobexConfigStatus reports, as globexSim, a failed resource of globexDevice as event 2 and waits until carol sees
// it; the resource ID is one of the globex IDs acme must never see.
func seedGlobexConfigStatus(t *testing.T, w *isolationWorld) {
	t.Helper()
	w.globexResource = "unit:globex-iso-" + uniqueSuffix() + ".service"
	version := waitBundleVersion(t, w.carol, w.globexDevice)
	sendBundleEvent(t, w.globexSim, 2, protocol.EventBundleApplied, map[string]any{
		"version": version, "changed": 0, "mode": "enforce",
		"resources": []map[string]any{{"id": w.globexResource, "status": "failed", "message": "globex-iso failure"}},
	})
	waitDeviceResources(t, w.carol, w.globexDevice, "q=globex-iso", func(i []resourceStatusItem) bool { return len(i) == 1 })
	w.globexIDs = append(w.globexIDs, w.globexResource)
}

// seedGlobexChangeSet applies, as carol, a document with only globex's update settings and a changed daily time, so
// that globex has a change set; the original settings are applied again when the gate ends. Sections other than the
// settings stay absent, so nothing of globex is deleted.
func seedGlobexChangeSet(t *testing.T, w *isolationWorld) {
	t.Helper()
	original := currentUpdateSettings(t, w.carol)
	changed := map[string]any{}
	for k, v := range original {
		changed[k] = v
	}
	changed["security_daily_at"] = "04:44"
	if original["security_daily_at"] == "04:44" {
		changed["security_daily_at"] = "04:45"
	}
	doc := func(updates map[string]any) map[string]any {
		return map[string]any{"api_version": "paddock/v1", "kind": "OrganizationConfig", "settings": map[string]any{"updates": updates}}
	}
	res := call(t, w.carol, http.MethodPut, "/api/v1/config", doc(changed))
	expectStatus(t, res, http.StatusOK, "")
	var out struct {
		ChangeSetID string `json:"change_set_id"`
	}
	if err := res.JSON(&out); err != nil || out.ChangeSetID == "" {
		t.Fatalf("globex apply: %v %s", err, res.Body)
	}
	w.globexChangeSet = out.ChangeSetID
	w.globexIDs = append(w.globexIDs, out.ChangeSetID)
	w.top.Cleanup(func() { _ = call(w.top, w.carol, http.MethodPut, "/api/v1/config", doc(original)) })
}

// seedGlobexRollout stages, as carol, a change of globex's update settings with rollouts switched on, completes the
// rollout at once and restores the rollout settings, so globex has a configuration rollout whose devices carol sees.
// It runs after seedGlobexChangeSet, whose cleanup restores the update settings. Rollouts are on in globex only for
// these few requests.
func seedGlobexRollout(t *testing.T, w *isolationWorld) {
	t.Helper()
	original := currentRolloutSettings(t, w.carol)
	on := map[string]any{}
	for k, v := range original {
		on[k] = v
	}
	on["enabled"], on["waves"], on["canary_device_group_id"] = true, []int{100}, nil
	expectStatus(t, call(t, w.carol, http.MethodPut, "/api/v1/settings/rollout", on), http.StatusOK, "")
	w.top.Cleanup(func() { _ = call(w.top, w.carol, http.MethodPut, "/api/v1/settings/rollout", original) })
	updates := currentUpdateSettings(t, w.carol)
	changed := map[string]any{}
	for k, v := range updates {
		changed[k] = v
	}
	changed["security_daily_at"] = "04:46"
	if updates["security_daily_at"] == "04:46" {
		changed["security_daily_at"] = "04:47"
	}
	res := call(t, w.carol, http.MethodPut, "/api/v1/config", map[string]any{"api_version": "paddock/v1", "kind": "OrganizationConfig",
		"settings": map[string]any{"updates": changed}})
	staged := stagedResultOf(t, res)
	if staged.RolloutID == nil {
		t.Fatalf("globex staged apply without a rollout: %s", res.Body)
	}
	w.globexRollout = *staged.RolloutID
	w.globexIDs = append(w.globexIDs, w.globexRollout)
	// Never leave an open rollout in globex: it would refuse globex's writes in every later run. Registered after the
	// settings restore, so it runs before it.
	w.top.Cleanup(func() {
		res := call(w.top, w.carol, http.MethodPost, "/api/v1/config-rollouts/"+w.globexRollout+"/complete", nil)
		if res.Status != http.StatusOK && res.Status != http.StatusConflict {
			w.top.Errorf("cleanup: complete globex rollout %s: HTTP %d %s", w.globexRollout, res.Status, res.Body)
		}
	})
	expectStatus(t, call(t, w.carol, http.MethodPost, "/api/v1/config-rollouts/"+w.globexRollout+"/complete", nil), http.StatusOK, "")
	expectStatus(t, call(t, w.carol, http.MethodPut, "/api/v1/settings/rollout", original), http.StatusOK, "")
}

// seedGlobexNotification creates a notification destination of globex that pseudonymizes user names, so its
// pseudonym lookup has a key.
func seedGlobexNotification(t *testing.T, w *isolationWorld) {
	t.Helper()
	renew := func(t *testing.T) { stepUp(t, w.carol, env.Carol, true) }
	body := webhookBody(destinationName("globex-iso"), notificationURL)
	body["pseudonymize_users"] = true
	renew(t)
	res := call(t, w.carol, http.MethodPost, "/api/v1/notification-destinations", body)
	expectStatus(t, res, http.StatusCreated, "")
	w.globexDestination = responseID(t, res).String()
	w.globexIDs = append(w.globexIDs, w.globexDestination)
	deleteDestinationOnCleanup(w.top, w.carol, renew, "/api/v1/notification-destinations/"+w.globexDestination)
}

// seedGlobexSoftwareSource creates a software source of globex (plan M13a decision 1).
func seedGlobexSoftwareSource(t *testing.T, w *isolationWorld) {
	t.Helper()
	renew := func(t *testing.T) { stepUp(t, w.carol, env.Carol, true) }
	renew(t)
	res := call(t, w.carol, http.MethodPost, softwareSources, sourceBody("globex-iso"))
	expectStatus(t, res, http.StatusCreated, "")
	w.globexSource = responseID(t, res).String()
	w.globexIDs = append(w.globexIDs, w.globexSource)
	deleteSourceOnCleanup(w.top, w.carol, renew, softwareSources+"/"+w.globexSource)
}

// seedGlobexConfigSecret creates a configuration secret of globex named globex-iso-*; it is deleted when the gate ends.
func seedGlobexConfigSecret(t *testing.T, w *isolationWorld) {
	t.Helper()
	carol := stepper{Portal: w.carol, stepUp: func(t *testing.T) { stepUp(t, w.carol, env.Carol, true) }}
	path := createCfgItem(w.top, carol, "globex-iso")
	w.globexCfgItem = strings.TrimPrefix(path, cfgItems+"/")
	w.globexIDs = append(w.globexIDs, w.globexCfgItem)
}

// seedGlobexNetwork creates a CA certificate, an EAP Wi-Fi profile naming it and a WireGuard profile of globex, all
// named globex-iso-* and scoped to globex's device group (PDK-1187); they are deleted when the gate ends.
func seedGlobexNetwork(t *testing.T, w *isolationWorld) {
	t.Helper()
	carol := stepper{Portal: w.carol, stepUp: func(t *testing.T) { stepUp(t, w.carol, env.Carol, true) }}
	create := func(collection string, body map[string]any) string {
		body["device_group_id"] = w.globexDeviceGroup
		path := createNetwork(w.top, carol, collection, body)
		id := strings.TrimPrefix(path, collection+"/")
		w.globexIDs = append(w.globexIDs, id)
		return id
	}
	w.globexNetworkCA = create(networkCAs, caBody(t, "globex-iso"))
	w.globexWiFi = create(networkWiFi, eapBody("globex-iso", w.globexNetworkCA))
	w.globexWireGuard = create(networkWireGuard, wireGuardBody("globex-iso"))
}

// seedGlobexSoftwareCatalog creates a catalog entry of globex (category globex-iso, using globex's source) with an
// assignment and an icon (plan M13a decisions 7 to
// 11); both are deleted with the entry.
func seedGlobexSoftwareCatalog(t *testing.T, w *isolationWorld) {
	t.Helper()
	body := entryBody("globex-iso")
	body["category"] = "globex-iso"
	body["source_id"] = w.globexSource
	res := call(t, w.carol, http.MethodPost, softwareCatalog, body)
	expectStatus(t, res, http.StatusCreated, "")
	w.globexEntry = createdID(w.top, w.carol, softwareCatalog, res)
	w.globexIDs = append(w.globexIDs, w.globexEntry)
	expectStatus(t, call(t, w.carol, http.MethodPut, softwareCatalog+"/"+w.globexEntry+"/icon", gatePNG(t)), http.StatusNoContent, "")
	res = call(t, w.carol, http.MethodPost, softwareAssignments, map[string]any{"catalog_entry_id": w.globexEntry, "intent": "hold"})
	expectStatus(t, res, http.StatusCreated, "")
	w.globexSoftwareAssignment = responseID(t, res).String()
	w.globexIDs = append(w.globexIDs, w.globexSoftwareAssignment)
}

// seedGlobexSoftwareRequest gives globex a device group of its own with a maintenance window and a device, offers the
// group an approval-required entry and opens a request of a globex user for it (plan M13c decisions 4 and 8 to 10). The
// entry is offered to that group only, so no other globex bundle changes. Everything is removed when the gate ends: the
// request with its entry.
func seedGlobexSoftwareRequest(t *testing.T, w *isolationWorld) {
	t.Helper()
	f := newRequestFixture(t, w.carol, "globex-iso-req")
	w.globexRequestGroup, w.globexRequestDevice = f.group, f.device.DeviceID
	res := call(t, w.carol, http.MethodPut, maintenanceWindowPath(f.group), nightlyWindow())
	expectStatus(t, res, http.StatusOK, "")
	deleteOnCleanup(t, w.carol, maintenanceWindowPath(f.group))
	entry := f.offer(t, "globex-iso-req-"+uniqueSuffix(), "required")
	user := "globex-iso-" + uniqueSuffix() + "@globex.test"
	f.ask(t, entry, user)
	w.globexSoftwareRequest = waitRequest(t, w.carol, entry, user, "requested", time.Minute).ID
	w.globexIDs = append(w.globexIDs, f.group, f.device.DeviceID, entry, w.globexSoftwareRequest)
}

// seedGlobexSoftwarePackage stores a package row in globex's repository directly: an upload needs the repository's
// signing key, which the worker generates (PDK-813), and the gate only needs a globex ID to address. It is removed
// when the gate ends.
func seedGlobexSoftwarePackage(t *testing.T, w *isolationWorld) {
	t.Helper()
	dsn, err := stack.PaddockOwnerDSN()
	if err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.Connect(testContext(t, time.Minute), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.Background()) }()
	id, org := uuid.NewString(), orgOf(t, w.carol)
	pkg := "globex-iso-" + uniqueSuffix()
	// The object key gets the organization as its own text parameter: PostgreSQL deduces one type per parameter, and
	// organization_id is uuid while the concatenation needs text (42P08).
	if _, err := conn.Exec(testContext(t, time.Minute), `INSERT INTO software_package (id, organization_id, package, version,
		architecture, size, sha256, object_key, control, uploaded_by) VALUES ($1, $2, $3, '1.0', 'amd64', 1, repeat('0', 64),
		'apt/' || $4 || '/pool/main/g/' || $3 || '/x.deb', '{}', 'gate')`, id, org, pkg, org.String()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		conn, err := pgx.Connect(context.Background(), dsn)
		if err != nil {
			t.Error(err)
			return
		}
		defer func() { _ = conn.Close(context.Background()) }()
		if _, err := conn.Exec(context.Background(), "DELETE FROM software_package WHERE id = $1", id); err != nil {
			t.Error(err)
		}
	})
	w.globexPackage = id
	w.globexIDs = append(w.globexIDs, id)
}

// settingsOnlyConfig is a document with acme's current update settings only: applying it changes and deletes nothing.
func settingsOnlyConfig(t *testing.T, p *env.Portal) map[string]any {
	t.Helper()
	return map[string]any{"api_version": "paddock/v1", "kind": "OrganizationConfig",
		"settings": map[string]any{"updates": currentUpdateSettings(t, p)}}
}

// seedGlobexIdentity creates, as carol, a local user in a user group, a permission profile and its assignment to the
// group — all named "globex-iso…" so the list searches find them. They are deleted when the gate ends.
func seedGlobexIdentity(t *testing.T, w *isolationWorld) {
	t.Helper()
	username := "globex-iso-" + uniqueSuffix() + "@globex.test"
	res := call(t, w.carol, http.MethodPost, "/api/v1/users", map[string]string{
		"username": username, "display_name": "globex-iso user",
	})
	expectStatus(t, res, http.StatusCreated, "")
	var created struct {
		User struct {
			ID string `json:"id"`
		} `json:"user"`
	}
	if err := res.JSON(&created); err != nil {
		t.Fatal(err)
	}
	w.globexUser = created.User.ID
	deleteOnCleanup(w.top, w.carol, "/api/v1/users/"+w.globexUser)
	res = call(t, w.carol, http.MethodPost, "/api/v1/user-groups", map[string]string{"slug": "globex-iso-" + uniqueSuffix(), "name": "globex-iso group"})
	expectStatus(t, res, http.StatusCreated, "")
	w.globexUserGroup = createdID(w.top, w.carol, "/api/v1/user-groups", res)
	res = call(t, w.carol, http.MethodPost, "/api/v1/user-groups/"+w.globexUserGroup+"/members", map[string]string{"user_id": w.globexUser})
	expectStatus(t, res, http.StatusNoContent, "")
	res = call(t, w.carol, http.MethodPost, "/api/v1/permission-profiles", map[string]any{
		"name": "globex-iso profile " + uniqueSuffix(), "class": "restricted", "commands": []string{"/usr/bin/systemctl restart globex.service"},
	})
	expectStatus(t, res, http.StatusCreated, "")
	w.globexProfile = createdID(w.top, w.carol, "/api/v1/permission-profiles", res)
	res = call(t, w.carol, http.MethodPost, "/api/v1/profile-assignments", map[string]any{
		"profile_id": w.globexProfile, "subject_type": "group", "subject_id": w.globexUserGroup,
	})
	expectStatus(t, res, http.StatusCreated, "")
	w.globexAssignment = createdID(w.top, w.carol, "/api/v1/profile-assignments", res)
	seedGlobexOffboarding(t, w, w.globexUser, username)
	w.globexIDs = append(w.globexIDs, w.globexUser, w.globexUserGroup, w.globexProfile, w.globexAssignment)
}

// seedGlobexOffboarding offboards a globex user, touching nothing in the identity provider: the user has no
// administrator account. It also runs right before the user-offboardings list is checked (listSeeds): the development
// stack counts the retention days in seconds, so a finished record seeded with the other fixtures is purged before a
// long gate reaches the route.
func seedGlobexOffboarding(t *testing.T, w *isolationWorld, userID, username string) {
	t.Helper()
	res := call(t, w.carol, http.MethodPost, "/api/v1/users/"+userID+"/offboard", map[string]any{
		"steps": []string{"revoke_api_tokens"}, "reason": "isolation gate", "confirm_username": username,
	})
	expectStatus(t, res, http.StatusOK, "")
	var offboarding struct {
		ID string `json:"id"`
	}
	if err := res.JSON(&offboarding); err != nil {
		t.Fatal(err)
	}
	w.globexOffboarding = offboarding.ID
	w.globexIDs = append(w.globexIDs, w.globexOffboarding)
}

// seedGlobexFreshOffboarding creates a further globex user and offboards it, so the offboarding list has a record
// that the retention has not reached yet.
func seedGlobexFreshOffboarding(t *testing.T, w *isolationWorld) {
	t.Helper()
	username := "globex-iso-" + uniqueSuffix() + "@globex.test"
	res := call(t, w.carol, http.MethodPost, "/api/v1/users", map[string]string{
		"username": username, "display_name": "globex-iso user",
	})
	expectStatus(t, res, http.StatusCreated, "")
	var created struct {
		User struct {
			ID string `json:"id"`
		} `json:"user"`
	}
	if err := res.JSON(&created); err != nil {
		t.Fatal(err)
	}
	deleteOnCleanup(w.top, w.carol, "/api/v1/users/"+created.User.ID)
	w.globexIDs = append(w.globexIDs, created.User.ID)
	seedGlobexOffboarding(t, w, created.User.ID, username)
}

// seedGlobexOwnersAndLogins makes, as carol, globexUser the owner of globexDevice and switches login history on
// (restored when the gate ends), so the user's devices have globex data to find; the session start itself is seeded
// right before the logins list is checked (seedGlobexLogin).
func seedGlobexOwnersAndLogins(t *testing.T, w *isolationWorld) {
	t.Helper()
	res := call(t, w.carol, http.MethodPut, "/api/v1/devices/"+w.globexDevice+"/owners", map[string]any{"user_ids": []string{w.globexUser}})
	expectStatus(t, res, http.StatusOK, "")
	original := currentLoginSettings(t, w.carol)
	w.top.Cleanup(func() { _ = call(w.top, w.carol, http.MethodPut, "/api/v1/settings/login", original) })
	expectStatus(t, putLoginHistory(t, w.carol, true, 365), http.StatusOK, "")
}

// seedGlobexLogin records one session start of globexDevice and waits until carol sees it. It runs right before the
// logins list is checked: the development stack counts the retention days in seconds, so a row seeded with the
// other fixtures could be purged before the gate reaches the route.
func seedGlobexLogin(t *testing.T, w *isolationWorld) {
	t.Helper()
	w.globexLogin = "globex-iso-" + uniqueSuffix() + "@globex.test"
	sendSessionLogins(t, w.globexSim, 3, w.globexLogin, time.Now().UTC().Truncate(time.Millisecond))
	query := "/api/v1/devices/" + w.globexDevice + "/logins?" + url.Values{"username": {strings.ToLower(w.globexLogin)}}.Encode()
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(time.Second) {
		var page struct {
			Total int `json:"total"`
		}
		res := call(t, w.carol, http.MethodGet, query, nil)
		expectStatus(t, res, http.StatusOK, "")
		if err := res.JSON(&page); err == nil && page.Total > 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the seeded globex login is not listed for carol within 30 s: %s", res.Body)
		}
	}
}

// seedGlobexDevices creates, as carol, a device group with an enrolled device (through the device API), an
// enrollment token, a managed file and a managed unit of that group — all named "globex-iso…" so the list searches
// find them.
func seedGlobexDevices(t *testing.T, w *isolationWorld) {
	t.Helper()
	w.globexDeviceGroup = namedGroup(t, w.carol, "globex isolation devices")
	tok := createToken(t, w.carol, tokenOptions{name: uniqueName("globex isolation token"), autoApprove: true})
	w.globexToken, w.globexEnrollment = tok.Token.ID, tok.EnrollmentConfig
	dev, s := enroll(t, tok.EnrollmentConfig, "globex-iso-"+uniqueSuffix())
	if s.Status != "active" {
		t.Fatalf("globex device enrollment %+v", s)
	}
	w.globexDevice, w.globexSim = dev.DeviceID, dev
	// One check-in without any update run makes it a device with overdue security updates (security_updates filter).
	if _, _, err := dev.Checkin(testContext(t, time.Minute)); err != nil {
		t.Fatal(err)
	}
	res := call(t, w.carol, http.MethodPut, "/api/v1/devices/"+dev.DeviceID+"/groups", map[string]any{"device_group_ids": []string{w.globexDeviceGroup}})
	expectStatus(t, res, http.StatusOK, "")
	res = call(t, w.carol, http.MethodPost, "/api/v1/managed-files", map[string]any{
		"path": "/etc/paddock-gates/globex-iso-" + uniqueSuffix() + ".conf", "content": "globex", "device_group_id": w.globexDeviceGroup,
	})
	expectStatus(t, res, http.StatusCreated, "")
	w.globexFile = createdID(t, w.carol, "/api/v1/managed-files", res)
	res = call(t, w.carol, http.MethodPost, "/api/v1/managed-units", map[string]any{
		"unit": testUnitPrefix + "globex-iso-" + uniqueSuffix() + ".service", "device_group_id": w.globexDeviceGroup,
	})
	expectStatus(t, res, http.StatusCreated, "")
	w.globexUnit = createdID(t, w.carol, "/api/v1/managed-units", res)
	res = call(t, w.carol, http.MethodPost, "/api/v1/devices/"+dev.DeviceID+"/local-admin/rotate", nil)
	expectStatus(t, res, http.StatusAccepted, "")
	w.globexIDs = append(w.globexIDs, w.globexDeviceGroup, w.globexToken, w.globexDevice, w.globexFile, w.globexUnit,
		responseID(t, res).String())
	res = call(t, w.carol, http.MethodPost, "/api/v1/package-holds", map[string]any{
		"package": "globex-iso-" + uniqueSuffix(), "device_group_id": w.globexDeviceGroup, "reason": "globex-iso",
	})
	expectStatus(t, res, http.StatusCreated, "")
	w.globexHold = createdID(t, w.carol, "/api/v1/package-holds", res)
	w.globexIDs = append(w.globexIDs, w.globexHold)
	// Its inventory, as the worker stores it from Fleet.
	w.globexCVE = uniqueCVE()
	pkg := "globex-iso-pkg-" + uniqueSuffix()
	storeInventory(t, dev.DeviceID, [][2]string{{pkg, "1.0"}}, [][4]string{{w.globexCVE, pkg, "1.0", "7.5"}})
	w.globexIDs = append(w.globexIDs, w.globexCVE)
	seedGlobexBaseline(t, dev.DeviceID)
	w.globexChangeRequest = seedGlobexChangeRequest(t, dev.DeviceID)
	w.globexIDs = append(w.globexIDs, w.globexChangeRequest)
	// A Destroy waits for its second approval forever: nothing is ever issued.
	stepUp(t, w.carol, env.Carol, true)
	hostname := getDevice(t, w.carol, dev.DeviceID).Hostname
	res = call(t, w.carol, http.MethodPost, "/api/v1/devices/"+dev.DeviceID+"/destroy", map[string]any{"confirm_hostname": hostname})
	expectStatus(t, res, http.StatusCreated, "")
	w.globexRevocation = responseID(t, res).String()
	w.globexIDs = append(w.globexIDs, w.globexRevocation)
	w.globexGroups = append(w.globexGroups, w.globexDeviceGroup)
	// An API token (plan M6c), still within carol's step-up.
	res = postAPIToken(t, w.carol, apiTokenName("globex-iso token"), "org_auditor", 2*time.Hour)
	expectStatus(t, res, http.StatusCreated, "")
	removeCreated(w.top, w.carol, "/api/v1/api-tokens", res)
	var apiTok apiTokenCreated
	if err := res.JSON(&apiTok); err != nil {
		t.Fatal(err)
	}
	w.globexAPIToken = apiTok.Token.ID
	w.globexIDs = append(w.globexIDs, w.globexAPIToken)
}

// itemFixture is an item operation on one globex resource.
func itemFixture(path func(w *isolationWorld) string, body any) isolationFixture {
	return isolationFixture{kind: isoItem, request: func(_ *testing.T, w *isolationWorld) (string, any) { return path(w), body }}
}

// isolationKind is what the gate expects from an operation called by an acme admin.
type isolationKind int

const (
	// isoItem: the operation addresses one globex resource by ID → 404 not_found without globex IDs.
	isoItem isolationKind = iota
	// isoList: the operation lists resources → 200 without globex IDs.
	isoList
	// isoOwn: the operation acts on the caller's own data → 2xx without globex IDs.
	isoOwn
	// isoOwnRefused: the operation acts on the caller's own data and the gate's request is refused for its own content
	// (4xx other than 404, e.g. a package upload without a package) → no globex IDs.
	isoOwnRefused
)

type isolationFixture struct {
	kind isolationKind
	// request returns the concrete path and body for alice; item fixtures create the globex resource first.
	request func(t *testing.T, w *isolationWorld) (path string, body any)
	// refusal is the problem code an isoOwnRefused operation must answer with, when the refusal is a known one.
	refusal string
	// ownAttempts marks the audit-event list: the failed or denied attempts of the gate's own actors are left out of the
	// leak check (withoutOwnFailedAttempts), because the item checks record them with the globex ID the gate sent.
	ownAttempts bool
}

// globexGroup creates a device group in globex as carol and returns its ID.
func globexGroup(t *testing.T, w *isolationWorld) string {
	t.Helper()
	res := call(t, w.carol, http.MethodPost, "/api/v1/device-groups", map[string]string{"name": uniqueName("globex isolation")})
	expectStatus(t, res, http.StatusCreated, "")
	id := createdID(w.top, w.carol, "/api/v1/device-groups", res)
	w.globexIDs = append(w.globexIDs, id)
	w.globexGroups = append(w.globexGroups, id)
	return id
}

// isolationFixtures maps every operation of api/openapi/admin.yaml below /api/v1/ ("METHOD path"). The gate
// fails when the contract has an operation without an entry here.
var isolationFixtures = map[string]isolationFixture{
	"GET /api/v1/config-secrets": {kind: isoList, request: func(*testing.T, *isolationWorld) (string, any) {
		return cfgItems + "?page_size=100", nil
	}},
	"POST /api/v1/config-secrets": {kind: isoOwn, request: func(*testing.T, *isolationWorld) (string, any) {
		return cfgItems, cfgCreateBody("acme-iso")
	}},
	"GET /api/v1/config-secrets/{id}":    itemFixture(func(w *isolationWorld) string { return cfgItems + "/" + w.globexCfgItem }, nil),
	"PUT /api/v1/config-secrets/{id}":    itemFixture(func(w *isolationWorld) string { return cfgItems + "/" + w.globexCfgItem }, map[string]any{"value": cfgPayload()}),
	"DELETE /api/v1/config-secrets/{id}": itemFixture(func(w *isolationWorld) string { return cfgItems + "/" + w.globexCfgItem }, nil),
	"GET /api/v1/me": {kind: isoOwn, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/me", nil
	}},
	"PATCH /api/v1/me": {kind: isoOwn, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/me", map[string]string{"locale": "en"}
	}},
	"GET /api/v1/device-groups": {kind: isoList, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/device-groups?page_size=100", nil
	}},
	"POST /api/v1/device-groups": {kind: isoOwn, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/device-groups", map[string]string{"name": uniqueName("acme isolation")}
	}},
	"GET /api/v1/device-groups/{id}": {kind: isoItem, request: func(t *testing.T, w *isolationWorld) (string, any) {
		return "/api/v1/device-groups/" + globexGroup(t, w), nil
	}},
	"PATCH /api/v1/device-groups/{id}": {kind: isoItem, request: func(t *testing.T, w *isolationWorld) (string, any) {
		return "/api/v1/device-groups/" + globexGroup(t, w), map[string]string{"name": "taken over by acme"}
	}},
	"DELETE /api/v1/device-groups/{id}": {kind: isoItem, request: func(t *testing.T, w *isolationWorld) (string, any) {
		return "/api/v1/device-groups/" + globexGroup(t, w), nil
	}},
	"GET /api/v1/overview": {kind: isoOwn, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/overview", nil
	}},
	"GET /api/v1/security-review": {kind: isoOwn, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/security-review", nil
	}},
	"GET /api/v1/access-review": {kind: isoOwn, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/access-review", nil
	}},
	"GET /api/v1/access-review/export": {kind: isoOwn, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/access-review/export?format=json", nil
	}},
	"GET /api/v1/patch-compliance": {kind: isoOwn, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/patch-compliance", nil
	}},
	"GET /api/v1/patch-compliance/export": {kind: isoOwn, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/patch-compliance/export?format=json", nil
	}},
	"GET /api/v1/compliance/current": {kind: isoOwn, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/compliance/current", nil
	}},
	"GET /api/v1/compliance/snapshots": {kind: isoList, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/compliance/snapshots?page_size=100", nil
	}},
	"GET /api/v1/compliance/snapshots/export": {kind: isoOwn, request: func(*testing.T, *isolationWorld) (string, any) {
		now := time.Now().UTC()
		return "/api/v1/compliance/snapshots/export?format=json&from=" + now.AddDate(0, 0, -30).Format(time.DateOnly) +
			"&to=" + now.Format(time.DateOnly), nil
	}},
	// A day without a snapshot of the caller's organization is 404 whatever other organizations hold.
	"GET /api/v1/compliance/snapshots/{day}": {kind: isoItem, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/compliance/snapshots/" + time.Now().UTC().AddDate(0, 0, 1).Format(time.DateOnly), nil
	}},
	"GET /api/v1/attention/devices": {kind: isoList, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/attention/devices?page_size=100", nil
	}},
	"GET /api/v1/audit-events": {kind: isoList, ownAttempts: true, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/audit-events?page_size=100", nil
	}},
	// Evidence integrity (plan M8b decision 30): a globex manifest's object key holds the globex organization ID.
	"GET /api/v1/audit/integrity": {kind: isoOwn, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/audit/integrity", nil
	}},
	"GET /api/v1/audit/verification-runs": {kind: isoList, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/audit/verification-runs?page_size=100", nil
	}},
	"GET /api/v1/audit/manifests": {kind: isoList, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/audit/manifests?page_size=100", nil
	}},
	// Evidence exports (plan M10 decision 30): alice requests one of acme's sealed days, the item is globex's export.
	"GET /api/v1/audit/exports": {kind: isoList, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/audit/exports?page_size=100", nil
	}},
	"POST /api/v1/audit/exports": {kind: isoOwn, request: func(t *testing.T, w *isolationWorld) (string, any) {
		day := acmeSealedDay(t, w)
		finishOpenExports(t, orgOf(t, w.alice))
		return "/api/v1/audit/exports", map[string]string{"from_day": day, "to_day": day, "purpose": "acme isolation gate"}
	}},
	// Signing keys (plan M10 decision 36) are the audit chain's public keys, shared by every organization.
	"GET /api/v1/audit/keys": {kind: isoOwn, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/audit/keys", nil
	}},
	// The export takes its organization from the principal only (PDK-1073): globex's IDs in the body, which the binder
	// ignores, and in the query change nothing, and acme, without a pending deletion, gets its own invalid_state.
	// TestRecoveryExportIsolation proves the same with a second organization whose deletion is pending.
	"POST /api/v1/recovery-export": {kind: isoOwnRefused, refusal: "invalid_state", request: func(t *testing.T, w *isolationWorld) (string, any) {
		globex := orgOf(t, w.carol).String()
		return "/api/v1/recovery-export?" + foreignOrgQuery(globex, w.globexDevice).Encode(),
			foreignOrgBody(globex, "globex", w.globexDevice)
	}},
	"GET /api/v1/audit/exports/{id}": {kind: isoItem, request: func(t *testing.T, w *isolationWorld) (string, any) {
		seedGlobexExport(t, w)
		return "/api/v1/audit/exports/" + w.globexExport, nil
	}},
	"GET /api/v1/audit/exports/{id}/download": {kind: isoItem, request: func(t *testing.T, w *isolationWorld) (string, any) {
		seedGlobexExport(t, w)
		return "/api/v1/audit/exports/" + w.globexExport + "/download", nil
	}},

	"GET /api/v1/enrollment-tokens": {kind: isoList, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/enrollment-tokens?page_size=100", nil
	}},
	"POST /api/v1/enrollment-tokens": {kind: isoOwn, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/enrollment-tokens", map[string]any{"name": uniqueName("acme isolation"), "max_uses": 1,
			"auto_approve": false, "expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}
	}},
	"GET /api/v1/enrollment-tokens/{id}":         itemFixture(func(w *isolationWorld) string { return "/api/v1/enrollment-tokens/" + w.globexToken }, nil),
	"POST /api/v1/enrollment-tokens/{id}/revoke": itemFixture(func(w *isolationWorld) string { return "/api/v1/enrollment-tokens/" + w.globexToken + "/revoke" }, nil),

	"GET /api/v1/api-tokens": {kind: isoList, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/api-tokens?page_size=100", nil
	}},
	// alice has a step-up (TestOrganizationIsolation), so the creation succeeds in acme.
	"POST /api/v1/api-tokens": {kind: isoOwn, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/api-tokens", map[string]any{"name": apiTokenName("acme isolation"), "role": "org_auditor",
			"expires_at": time.Now().Add(2 * time.Hour).UTC().Format(time.RFC3339)}
	}},
	"GET /api/v1/api-tokens/{id}":         itemFixture(func(w *isolationWorld) string { return "/api/v1/api-tokens/" + w.globexAPIToken }, nil),
	"POST /api/v1/api-tokens/{id}/revoke": itemFixture(func(w *isolationWorld) string { return "/api/v1/api-tokens/" + w.globexAPIToken + "/revoke" }, nil),

	"GET /api/v1/notification-destinations": {kind: isoList, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/notification-destinations?page_size=100", nil
	}},
	"POST /api/v1/notification-destinations": {kind: isoOwn, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/notification-destinations", webhookBody(destinationName("acme-iso"), notificationURL)
	}},
	"GET /api/v1/notification-destinations/{id}":    itemFixture(func(w *isolationWorld) string { return "/api/v1/notification-destinations/" + w.globexDestination }, nil),
	"PUT /api/v1/notification-destinations/{id}":    itemFixture(func(w *isolationWorld) string { return "/api/v1/notification-destinations/" + w.globexDestination }, map[string]any{"name": "acme-iso", "enabled": true, "filter_mode": "all"}),
	"DELETE /api/v1/notification-destinations/{id}": itemFixture(func(w *isolationWorld) string { return "/api/v1/notification-destinations/" + w.globexDestination }, nil),
	"POST /api/v1/notification-destinations/{id}/rotate-secret": itemFixture(func(w *isolationWorld) string {
		return "/api/v1/notification-destinations/" + w.globexDestination + "/rotate-secret"
	}, nil),
	"POST /api/v1/notification-destinations/{id}/test": itemFixture(func(w *isolationWorld) string {
		return "/api/v1/notification-destinations/" + w.globexDestination + "/test"
	}, nil),
	"POST /api/v1/notification-destinations/{id}/replay": itemFixture(func(w *isolationWorld) string {
		return "/api/v1/notification-destinations/" + w.globexDestination + "/replay"
	}, map[string]any{"from_forward_seq": 1}),
	"POST /api/v1/notification-destinations/{id}/resolve-pseudonym": itemFixture(func(w *isolationWorld) string {
		return "/api/v1/notification-destinations/" + w.globexDestination + "/resolve-pseudonym"
	},
		map[string]any{"pseudonym": "u_0123456789abcdef01234567"}),
	"GET /api/v1/notification-destinations/{id}/resolve-pseudonym/{lookup_id}": itemFixture(func(w *isolationWorld) string {
		return "/api/v1/notification-destinations/" + w.globexDestination + "/resolve-pseudonym/" + uuid.NewString()
	}, nil),
	"GET /api/v1/findings": {kind: isoList, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/findings?page_size=100", nil
	}},
	"GET /api/v1/findings/{id}": itemFixture(func(w *isolationWorld) string { return "/api/v1/findings/" + w.globexFinding }, nil),
	"POST /api/v1/findings/{id}/acknowledge": itemFixture(func(w *isolationWorld) string {
		return "/api/v1/findings/" + w.globexFinding + "/acknowledge"
	}, nil),
	"POST /api/v1/findings/{id}/assign": itemFixture(func(w *isolationWorld) string {
		return "/api/v1/findings/" + w.globexFinding + "/assign"
	}, map[string]any{"assignee_id": nil}),
	"POST /api/v1/findings/{id}/close": itemFixture(func(w *isolationWorld) string {
		return "/api/v1/findings/" + w.globexFinding + "/close"
	}, map[string]any{"resolution": "resolved", "reason": "acme-iso"}),
	"POST /api/v1/findings/{id}/reopen": itemFixture(func(w *isolationWorld) string {
		return "/api/v1/findings/" + w.globexFinding + "/reopen"
	}, map[string]any{"reason": "acme-iso"}),
	"GET /api/v1/accounts": {kind: isoList, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/accounts?page_size=100", nil
	}},
	"GET /api/v1/network/ca-certificates": {kind: isoList, request: func(*testing.T, *isolationWorld) (string, any) {
		return networkCAs + "?page_size=100", nil
	}},
	"POST /api/v1/network/ca-certificates": {kind: isoOwn, request: func(t *testing.T, _ *isolationWorld) (string, any) {
		return networkCAs, caBody(t, "acme-iso")
	}},
	"GET /api/v1/network/ca-certificates/{id}":    itemFixture(func(w *isolationWorld) string { return networkCAs + "/" + w.globexNetworkCA }, nil),
	"PUT /api/v1/network/ca-certificates/{id}":    itemFixture(func(w *isolationWorld) string { return networkCAs + "/" + w.globexNetworkCA }, map[string]any{"name": "acme-iso", "pem": "x"}),
	"DELETE /api/v1/network/ca-certificates/{id}": itemFixture(func(w *isolationWorld) string { return networkCAs + "/" + w.globexNetworkCA }, nil),
	"GET /api/v1/network/wifi-profiles": {kind: isoList, request: func(*testing.T, *isolationWorld) (string, any) {
		return networkWiFi + "?page_size=100", nil
	}},
	// Naming globex's CA certificate is refused like naming one that does not exist.
	"POST /api/v1/network/wifi-profiles": {kind: isoOwnRefused, refusal: "invalid_request", request: func(_ *testing.T, w *isolationWorld) (string, any) {
		return networkWiFi, eapBody("acme-iso", w.globexNetworkCA)
	}},
	"GET /api/v1/network/wifi-profiles/{id}":    itemFixture(func(w *isolationWorld) string { return networkWiFi + "/" + w.globexWiFi }, nil),
	"PUT /api/v1/network/wifi-profiles/{id}":    itemFixture(func(w *isolationWorld) string { return networkWiFi + "/" + w.globexWiFi }, map[string]any{"name": "acme-iso", "ssid": "x", "security": "wpa_psk"}),
	"DELETE /api/v1/network/wifi-profiles/{id}": itemFixture(func(w *isolationWorld) string { return networkWiFi + "/" + w.globexWiFi }, nil),
	"GET /api/v1/network/wireguard-profiles": {kind: isoList, request: func(*testing.T, *isolationWorld) (string, any) {
		return networkWireGuard + "?page_size=100", nil
	}},
	"POST /api/v1/network/wireguard-profiles": {kind: isoOwn, request: func(*testing.T, *isolationWorld) (string, any) {
		return networkWireGuard, wireGuardBody("acme-iso")
	}},
	"GET /api/v1/network/wireguard-profiles/{id}":    itemFixture(func(w *isolationWorld) string { return networkWireGuard + "/" + w.globexWireGuard }, nil),
	"PUT /api/v1/network/wireguard-profiles/{id}":    itemFixture(func(w *isolationWorld) string { return networkWireGuard + "/" + w.globexWireGuard }, wireGuardBody("acme-iso")),
	"DELETE /api/v1/network/wireguard-profiles/{id}": itemFixture(func(w *isolationWorld) string { return networkWireGuard + "/" + w.globexWireGuard }, nil),
	// WireGuard peers (PDK-1345): globex's profile is not_found for acme, with or without a device of globex.
	"GET /api/v1/network/wireguard-profiles/{id}/peers":        itemFixture(func(w *isolationWorld) string { return networkWireGuard + "/" + w.globexWireGuard + "/peers" }, nil),
	"GET /api/v1/network/wireguard-profiles/{id}/peers/export": itemFixture(func(w *isolationWorld) string { return networkWireGuard + "/" + w.globexWireGuard + "/peers/export" }, nil),
	"POST /api/v1/network/wireguard-profiles/{id}/peers/{device_id}/revoke": itemFixture(func(w *isolationWorld) string {
		return networkWireGuard + "/" + w.globexWireGuard + "/peers/" + w.globexDevice + "/revoke"
	}, map[string]any{"reason": "acme-iso"}),
	"POST /api/v1/network/wireguard-profiles/{id}/peers/{device_id}/reinstate": itemFixture(func(w *isolationWorld) string {
		return networkWireGuard + "/" + w.globexWireGuard + "/peers/" + w.globexDevice + "/reinstate"
	}, nil),
	"POST /api/v1/network/wireguard-profiles/{id}/peers/{device_id}/rotate-key": itemFixture(func(w *isolationWorld) string {
		return networkWireGuard + "/" + w.globexWireGuard + "/peers/" + w.globexDevice + "/rotate-key"
	}, map[string]any{"immediate": true}),
	"POST /api/v1/network/wireguard-profiles/{id}/rotate-keys": itemFixture(func(w *isolationWorld) string { return networkWireGuard + "/" + w.globexWireGuard + "/rotate-keys" }, nil),
	"POST /api/v1/devices/{id}/reinstate-vpn":                  itemFixture(func(w *isolationWorld) string { return "/api/v1/devices/" + w.globexDevice + "/reinstate-vpn" }, nil),
	"GET /api/v1/software-sources": {kind: isoList, request: func(*testing.T, *isolationWorld) (string, any) {
		return softwareSources + "?page_size=100", nil
	}},
	"POST /api/v1/software-sources": {kind: isoOwn, request: func(*testing.T, *isolationWorld) (string, any) {
		return softwareSources, sourceBody("acme-iso")
	}},
	"GET /api/v1/software-sources/{id}":    itemFixture(func(w *isolationWorld) string { return softwareSources + "/" + w.globexSource }, nil),
	"PATCH /api/v1/software-sources/{id}":  itemFixture(func(w *isolationWorld) string { return softwareSources + "/" + w.globexSource }, map[string]any{"name": "acme-iso"}),
	"DELETE /api/v1/software-sources/{id}": itemFixture(func(w *isolationWorld) string { return softwareSources + "/" + w.globexSource }, nil),
	"GET /api/v1/software-packages": {kind: isoList, request: func(*testing.T, *isolationWorld) (string, any) {
		return softwarePackages + "?page_size=100", nil
	}},
	"POST /api/v1/software-packages": {kind: isoOwnRefused, request: func(*testing.T, *isolationWorld) (string, any) {
		return softwarePackages, map[string]any{"package": "acme-iso"}
	}},
	"DELETE /api/v1/software-packages/{id}": itemFixture(func(w *isolationWorld) string { return softwarePackages + "/" + w.globexPackage }, nil),
	"GET /api/v1/software-repository": {kind: isoOwn, request: func(*testing.T, *isolationWorld) (string, any) {
		return softwareRepository, nil
	}},
	"POST /api/v1/software-repository/rotate-credential": {kind: isoOwn, request: func(*testing.T, *isolationWorld) (string, any) {
		return softwareRepository + "/rotate-credential", nil
	}},
	// The rotation needs the organization's first signing key, which the worker generates (PDK-813).
	"POST /api/v1/software-repository/rotate-key": {kind: isoOwn, request: func(t *testing.T, w *isolationWorld) (string, any) {
		awaitSigningKey(t, w.alice)
		return softwareRepository + "/rotate-key", nil
	}},
	"GET /api/v1/software-catalog": {kind: isoList, request: func(*testing.T, *isolationWorld) (string, any) {
		return softwareCatalog + "?page_size=100", nil
	}},
	"POST /api/v1/software-catalog": {kind: isoOwn, request: func(*testing.T, *isolationWorld) (string, any) {
		return softwareCatalog, entryBody("acme-iso")
	}},
	"GET /api/v1/software-catalog/{id}": itemFixture(func(w *isolationWorld) string { return softwareCatalog + "/" + w.globexEntry }, nil),
	"PATCH /api/v1/software-catalog/{id}": itemFixture(func(w *isolationWorld) string { return softwareCatalog + "/" + w.globexEntry },
		entryBody("acme-iso")),
	"DELETE /api/v1/software-catalog/{id}": itemFixture(func(w *isolationWorld) string { return softwareCatalog + "/" + w.globexEntry }, nil),
	"GET /api/v1/software-catalog/{id}/icon": itemFixture(func(w *isolationWorld) string {
		return softwareCatalog + "/" + w.globexEntry + "/icon"
	}, nil),
	"PUT /api/v1/software-catalog/{id}/icon": itemFixture(func(w *isolationWorld) string {
		return softwareCatalog + "/" + w.globexEntry + "/icon"
	}, map[string]any{}),
	"GET /api/v1/software-catalog/{id}/devices": itemFixture(func(w *isolationWorld) string {
		return softwareCatalog + "/" + w.globexEntry + "/devices"
	}, nil),
	"GET /api/v1/devices/{id}/managed-software": itemFixture(func(w *isolationWorld) string {
		return "/api/v1/devices/" + w.globexDevice + "/managed-software"
	}, nil),
	"GET /api/v1/users/{id}/software": itemFixture(func(w *isolationWorld) string { return "/api/v1/users/" + w.globexUser + "/software" }, nil),
	"GET /api/v1/compile-warnings": {kind: isoList, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/compile-warnings?page_size=100", nil
	}},
	"GET /api/v1/software-requests": {kind: isoList, request: func(*testing.T, *isolationWorld) (string, any) {
		return softwareRequests + "?page_size=100", nil
	}},
	"GET /api/v1/software-requests/{id}": itemFixture(func(w *isolationWorld) string { return softwareRequests + "/" + w.globexSoftwareRequest }, nil),
	"POST /api/v1/software-requests/{id}/approve": itemFixture(func(w *isolationWorld) string {
		return softwareRequests + "/" + w.globexSoftwareRequest + "/approve"
	}, map[string]any{"reason": "acme-iso"}),
	"POST /api/v1/software-requests/{id}/deny": itemFixture(func(w *isolationWorld) string {
		return softwareRequests + "/" + w.globexSoftwareRequest + "/deny"
	}, map[string]any{"reason": "acme-iso"}),
	"GET /api/v1/device-groups/{id}/maintenance-window": itemFixture(func(w *isolationWorld) string {
		return maintenanceWindowPath(w.globexRequestGroup)
	}, nil),
	"PUT /api/v1/device-groups/{id}/maintenance-window": itemFixture(func(w *isolationWorld) string {
		return maintenanceWindowPath(w.globexRequestGroup)
	}, nightlyWindow()),
	"DELETE /api/v1/device-groups/{id}/maintenance-window": itemFixture(func(w *isolationWorld) string {
		return maintenanceWindowPath(w.globexRequestGroup)
	}, nil),
	"GET /api/v1/software-assignments": {kind: isoList, request: func(*testing.T, *isolationWorld) (string, any) {
		return softwareAssignments + "?page_size=100", nil
	}},
	// An assignment of acme's own cannot name globex's entry: the entry is not found.
	"POST /api/v1/software-assignments": {kind: isoItem, request: func(_ *testing.T, w *isolationWorld) (string, any) {
		return softwareAssignments, map[string]any{"catalog_entry_id": w.globexEntry, "intent": "hold"}
	}},
	"GET /api/v1/software-assignments/{id}": itemFixture(func(w *isolationWorld) string { return softwareAssignments + "/" + w.globexSoftwareAssignment }, nil),
	"PATCH /api/v1/software-assignments/{id}": itemFixture(func(w *isolationWorld) string { return softwareAssignments + "/" + w.globexSoftwareAssignment },
		map[string]any{"intent": "forbid"}),
	"DELETE /api/v1/software-assignments/{id}": itemFixture(func(w *isolationWorld) string { return softwareAssignments + "/" + w.globexSoftwareAssignment }, nil),
	"GET /api/v1/settings/watched-units": {kind: isoOwn, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/settings/watched-units", nil
	}},
	"PUT /api/v1/settings/watched-units": {kind: isoOwn, request: func(t *testing.T, w *isolationWorld) (string, any) {
		res := call(t, w.alice, http.MethodGet, "/api/v1/settings/watched-units", nil)
		expectStatus(t, res, http.StatusOK, "")
		var cur struct {
			Units []string `json:"units"`
		}
		if err := res.JSON(&cur); err != nil {
			t.Fatal(err)
		}
		if cur.Units == nil {
			cur.Units = []string{}
		}
		return "/api/v1/settings/watched-units", map[string]any{"units": cur.Units}
	}},
	"GET /api/v1/audit-events/feed": {kind: isoOwn, ownAttempts: true, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/audit-events/feed?limit=1000", nil
	}},
	"GET /api/v1/notification-capabilities": {kind: isoOwn, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/notification-capabilities", nil
	}},

	"GET /api/v1/config": {kind: isoOwn, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/config", nil
	}},
	"PUT /api/v1/config": {kind: isoOwn, request: func(t *testing.T, w *isolationWorld) (string, any) {
		return "/api/v1/config?dry_run=true", settingsOnlyConfig(t, w.alice)
	}},
	"GET /api/v1/change-sets": {kind: isoList, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/change-sets?page_size=100", nil
	}},
	"GET /api/v1/change-sets/{id}": itemFixture(func(w *isolationWorld) string { return "/api/v1/change-sets/" + w.globexChangeSet }, nil),
	"GET /api/v1/config-rollouts": {kind: isoList, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/config-rollouts?page_size=100", nil
	}},
	"GET /api/v1/config-rollouts/{id}": itemFixture(func(w *isolationWorld) string { return "/api/v1/config-rollouts/" + w.globexRollout }, nil),
	"GET /api/v1/config-rollouts/{id}/devices": itemFixture(func(w *isolationWorld) string {
		return "/api/v1/config-rollouts/" + w.globexRollout + "/devices"
	}, nil),
	"POST /api/v1/config-rollouts/{id}/halt": itemFixture(func(w *isolationWorld) string {
		return "/api/v1/config-rollouts/" + w.globexRollout + "/halt"
	}, map[string]any{"reason": "isolation"}),
	"POST /api/v1/config-rollouts/{id}/resume": itemFixture(func(w *isolationWorld) string {
		return "/api/v1/config-rollouts/" + w.globexRollout + "/resume"
	}, nil),
	"POST /api/v1/config-rollouts/{id}/advance": itemFixture(func(w *isolationWorld) string {
		return "/api/v1/config-rollouts/" + w.globexRollout + "/advance"
	}, nil),
	"POST /api/v1/config-rollouts/{id}/complete": itemFixture(func(w *isolationWorld) string {
		return "/api/v1/config-rollouts/" + w.globexRollout + "/complete"
	}, nil),
	"POST /api/v1/change-sets/{id}/revert": itemFixture(func(w *isolationWorld) string {
		return "/api/v1/change-sets/" + w.globexChangeSet + "/revert?dry_run=true"
	}, nil),

	"GET /api/v1/devices": {kind: isoList, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/devices?page_size=100", nil
	}},
	"GET /api/v1/devices/{id}":                     itemFixture(func(w *isolationWorld) string { return "/api/v1/devices/" + w.globexDevice }, nil),
	"POST /api/v1/devices/{id}/approve":            itemFixture(func(w *isolationWorld) string { return "/api/v1/devices/" + w.globexDevice + "/approve" }, nil),
	"POST /api/v1/devices/{id}/reject":             itemFixture(func(w *isolationWorld) string { return "/api/v1/devices/" + w.globexDevice + "/reject" }, nil),
	"POST /api/v1/devices/{id}/release-quarantine": itemFixture(func(w *isolationWorld) string { return "/api/v1/devices/" + w.globexDevice + "/release-quarantine" }, nil),
	"POST /api/v1/devices/{id}/update-agent":       itemFixture(func(w *isolationWorld) string { return "/api/v1/devices/" + w.globexDevice + "/update-agent" }, nil),
	"POST /api/v1/devices/{id}/uninstall": itemFixture(func(w *isolationWorld) string { return "/api/v1/devices/" + w.globexDevice + "/uninstall" },
		map[string]any{"mode": "leave", "confirm_hostname": "x", "reason": "isolation"}),
	"GET /api/v1/devices/{id}/uninstall/release-file": itemFixture(func(w *isolationWorld) string {
		return "/api/v1/devices/" + w.globexDevice + "/uninstall/release-file"
	}, nil),
	"POST /api/v1/devices/{id}/uninstall/cancel": itemFixture(func(w *isolationWorld) string { return "/api/v1/devices/" + w.globexDevice + "/uninstall/cancel" }, nil),
	"POST /api/v1/devices/{id}/encrypt": itemFixture(func(w *isolationWorld) string { return "/api/v1/devices/" + w.globexDevice + "/encrypt" },
		map[string]any{"confirm_hostname": "x", "reason": "isolation", "backup_confirmed": true}),
	"POST /api/v1/devices/{id}/encrypt/cancel": itemFixture(func(w *isolationWorld) string { return "/api/v1/devices/" + w.globexDevice + "/encrypt/cancel" },
		map[string]any{"confirm_hostname": "x"}),
	"POST /api/v1/devices/{id}/retire": itemFixture(func(w *isolationWorld) string { return "/api/v1/devices/" + w.globexDevice + "/retire" }, nil),
	"POST /api/v1/devices/{id}/enforce": itemFixture(func(w *isolationWorld) string { return "/api/v1/devices/" + w.globexDevice + "/enforce" },
		map[string]any{"hostname": "x"}),
	"PUT /api/v1/devices/{id}/groups": itemFixture(func(w *isolationWorld) string { return "/api/v1/devices/" + w.globexDevice + "/groups" },
		map[string]any{"device_group_ids": []string{}}),
	"GET /api/v1/devices/{id}/logins": itemFixture(func(w *isolationWorld) string { return "/api/v1/devices/" + w.globexDevice + "/logins" }, nil),
	"PUT /api/v1/devices/{id}/owners": itemFixture(func(w *isolationWorld) string { return "/api/v1/devices/" + w.globexDevice + "/owners" },
		map[string]any{"user_ids": []string{}}),
	"POST /api/v1/devices/{id}/hand-over": itemFixture(func(w *isolationWorld) string { return "/api/v1/devices/" + w.globexDevice + "/hand-over" },
		map[string]any{"new_owner_ids": []string{}, "reason": "isolation", "confirm_hostname": "x"}),
	"GET /api/v1/devices/{id}/handovers": itemFixture(func(w *isolationWorld) string { return "/api/v1/devices/" + w.globexDevice + "/handovers" }, nil),
	"PUT /api/v1/devices/{id}/handovers/{handover_id}/checklist": itemFixture(func(w *isolationWorld) string {
		return "/api/v1/devices/" + w.globexDevice + "/handovers/" + uuid.NewString() + "/checklist"
	}, map[string]any{"boot_pin_changed": true, "previous_user_data_handled": true}),
	"PUT /api/v1/devices/{id}/name": itemFixture(func(w *isolationWorld) string { return "/api/v1/devices/" + w.globexDevice + "/name" },
		map[string]any{"name": "isolation-name"}),
	"GET /api/v1/devices/{id}/effective-config": itemFixture(func(w *isolationWorld) string { return "/api/v1/devices/" + w.globexDevice + "/effective-config" }, nil),
	"GET /api/v1/device-groups/{id}/devices":    itemFixture(func(w *isolationWorld) string { return "/api/v1/device-groups/" + w.globexDeviceGroup + "/devices" }, nil),

	"GET /api/v1/managed-files": {kind: isoList, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/managed-files?page_size=100", nil
	}},
	"POST /api/v1/managed-files": {kind: isoOwn, request: func(t *testing.T, w *isolationWorld) (string, any) {
		return "/api/v1/managed-files", map[string]any{"path": "/etc/paddock-gates/acme-iso-" + uniqueSuffix() + ".conf", "content": "acme",
			"device_group_id": namedGroup(t, w.alice, "acme isolation scope")}
	}},
	"GET /api/v1/managed-files/{id}":    itemFixture(func(w *isolationWorld) string { return "/api/v1/managed-files/" + w.globexFile }, nil),
	"PATCH /api/v1/managed-files/{id}":  itemFixture(func(w *isolationWorld) string { return "/api/v1/managed-files/" + w.globexFile }, map[string]any{"content": "taken over by acme"}),
	"DELETE /api/v1/managed-files/{id}": itemFixture(func(w *isolationWorld) string { return "/api/v1/managed-files/" + w.globexFile }, nil),
	// alice has a step-up (TestOrganizationIsolation), so the confirmations reach the lookup.
	"POST /api/v1/managed-files/{id}/confirm-sensitive": itemFixture(func(w *isolationWorld) string {
		return "/api/v1/managed-files/" + w.globexFile + "/confirm-sensitive"
	}, nil),
	"POST /api/v1/permission-profiles/{id}/confirm-root-grant": itemFixture(func(w *isolationWorld) string {
		return "/api/v1/permission-profiles/" + w.globexProfile + "/confirm-root-grant"
	}, nil),

	"GET /api/v1/managed-units": {kind: isoList, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/managed-units?page_size=100", nil
	}},
	"POST /api/v1/managed-units": {kind: isoOwn, request: func(t *testing.T, w *isolationWorld) (string, any) {
		return "/api/v1/managed-units", map[string]any{"unit": testUnitPrefix + "acme-iso-" + uniqueSuffix() + ".service",
			"device_group_id": namedGroup(t, w.alice, "acme isolation scope")}
	}},
	"GET /api/v1/managed-units/{id}":    itemFixture(func(w *isolationWorld) string { return "/api/v1/managed-units/" + w.globexUnit }, nil),
	"PATCH /api/v1/managed-units/{id}":  itemFixture(func(w *isolationWorld) string { return "/api/v1/managed-units/" + w.globexUnit }, map[string]any{"enabled": false}),
	"DELETE /api/v1/managed-units/{id}": itemFixture(func(w *isolationWorld) string { return "/api/v1/managed-units/" + w.globexUnit }, nil),

	"GET /api/v1/users": {kind: isoList, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/users?page_size=100", nil
	}},
	"POST /api/v1/users": {kind: isoOwn, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/users", map[string]string{"username": "acme-iso-" + uniqueSuffix() + "@acme.test", "display_name": "acme-iso"}
	}},
	"GET /api/v1/users/{id}":                   itemFixture(func(w *isolationWorld) string { return "/api/v1/users/" + w.globexUser }, nil),
	"PATCH /api/v1/users/{id}":                 itemFixture(func(w *isolationWorld) string { return "/api/v1/users/" + w.globexUser }, map[string]string{"display_name": "taken over by acme"}),
	"DELETE /api/v1/users/{id}":                itemFixture(func(w *isolationWorld) string { return "/api/v1/users/" + w.globexUser }, nil),
	"POST /api/v1/users/{id}/lock":             itemFixture(func(w *isolationWorld) string { return "/api/v1/users/" + w.globexUser + "/lock" }, nil),
	"POST /api/v1/users/{id}/unlock":           itemFixture(func(w *isolationWorld) string { return "/api/v1/users/" + w.globexUser + "/unlock" }, nil),
	"POST /api/v1/users/{id}/enrolment-link":   itemFixture(func(w *isolationWorld) string { return "/api/v1/users/" + w.globexUser + "/enrolment-link" }, nil),
	"GET /api/v1/users/{id}/devices":           itemFixture(func(w *isolationWorld) string { return "/api/v1/users/" + w.globexUser + "/devices" }, nil),
	"GET /api/v1/users/{id}/effective-profile": itemFixture(func(w *isolationWorld) string { return "/api/v1/users/" + w.globexUser + "/effective-profile" }, nil),
	"GET /api/v1/users/{id}/offboarding-plan":  itemFixture(func(w *isolationWorld) string { return "/api/v1/users/" + w.globexUser + "/offboarding-plan" }, nil),
	"POST /api/v1/users/{id}/offboard": itemFixture(func(w *isolationWorld) string { return "/api/v1/users/" + w.globexUser + "/offboard" },
		map[string]any{"steps": []string{"lock_user"}, "reason": "taken over by acme", "confirm_username": "x@globex.test"}),
	"GET /api/v1/user-offboardings": {kind: isoList, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/user-offboardings?page_size=100", nil
	}},
	"GET /api/v1/user-offboardings/{id}":        itemFixture(func(w *isolationWorld) string { return "/api/v1/user-offboardings/" + w.globexOffboarding }, nil),
	"POST /api/v1/user-offboardings/{id}/retry": itemFixture(func(w *isolationWorld) string { return "/api/v1/user-offboardings/" + w.globexOffboarding + "/retry" }, nil),

	"GET /api/v1/user-groups": {kind: isoList, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/user-groups?page_size=100", nil
	}},
	"POST /api/v1/user-groups": {kind: isoOwn, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/user-groups", map[string]string{"slug": "acme-iso-" + uniqueSuffix(), "name": "acme-iso"}
	}},
	"GET /api/v1/user-groups/{id}":          itemFixture(func(w *isolationWorld) string { return "/api/v1/user-groups/" + w.globexUserGroup }, nil),
	"PATCH /api/v1/user-groups/{id}":        itemFixture(func(w *isolationWorld) string { return "/api/v1/user-groups/" + w.globexUserGroup }, map[string]string{"name": "taken over by acme"}),
	"DELETE /api/v1/user-groups/{id}":       itemFixture(func(w *isolationWorld) string { return "/api/v1/user-groups/" + w.globexUserGroup }, nil),
	"GET /api/v1/user-groups/{id}/members":  itemFixture(func(w *isolationWorld) string { return "/api/v1/user-groups/" + w.globexUserGroup + "/members" }, nil),
	"POST /api/v1/user-groups/{id}/members": itemFixture(func(w *isolationWorld) string { return "/api/v1/user-groups/" + w.globexUserGroup + "/members" }, map[string]string{"user_id": "00000000-0000-4000-8000-000000000000"}),
	"DELETE /api/v1/user-groups/{id}/members/{user_id}": itemFixture(func(w *isolationWorld) string {
		return "/api/v1/user-groups/" + w.globexUserGroup + "/members/" + w.globexUser
	}, nil),
	"GET /api/v1/upstream-groups": {kind: isoList, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/upstream-groups?page_size=100", nil
	}},

	"GET /api/v1/settings/login": {kind: isoOwn, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/settings/login", nil
	}},
	"PUT /api/v1/settings/login": {kind: isoOwn, request: func(t *testing.T, w *isolationWorld) (string, any) {
		return "/api/v1/settings/login", currentLoginSettings(t, w.alice)
	}},

	"GET /api/v1/settings/managed-files": {kind: isoOwn, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/settings/managed-files", nil
	}},
	// The roots every gate relies on: the PUT writes acme's current list back (alice has a step-up in this gate).
	// After acmeOperatorRoots, which this gate calls first, no gate changes acme's list, so it cannot lose a root.
	"PUT /api/v1/settings/managed-files": {kind: isoOwn, request: func(t *testing.T, w *isolationWorld) (string, any) {
		operatorRootsMu.Lock()
		defer operatorRootsMu.Unlock()
		res := call(t, w.alice, http.MethodGet, "/api/v1/settings/managed-files", nil)
		var s struct {
			OperatorRoots []string `json:"operator_roots"`
		}
		if err := res.JSON(&s); err != nil {
			t.Fatal(err)
		}
		return "/api/v1/settings/managed-files", map[string]any{"operator_roots": s.OperatorRoots}
	}},
	"GET /api/v1/settings/dms": {kind: isoOwn, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/settings/dms", nil
	}},
	"PUT /api/v1/settings/dms": {kind: isoOwn, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/settings/dms", map[string]any{"enabled": false, "period_days": 30, "warn_days": []int{3, 1}}
	}},
	"GET /api/v1/settings/mcp": {kind: isoOwn, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/settings/mcp", nil
	}},
	// The MCP gates rely on acme's policy: the PUT writes the current one back.
	"PUT /api/v1/settings/mcp": {kind: isoOwn, request: func(t *testing.T, w *isolationWorld) (string, any) {
		return "/api/v1/settings/mcp", currentMCPPolicy(t, w.alice, "/api/v1/settings/mcp")
	}},
	// alice's MCP write opt-in is withdrawn again when the enable sub-test ends.
	"POST /api/v1/me/mcp-write/enable": {kind: isoOwn, request: func(t *testing.T, w *isolationWorld) (string, any) {
		t.Cleanup(func() {
			expectStatus(t, call(t, w.alice, http.MethodPost, "/api/v1/me/mcp-write/disable", nil), http.StatusOK, "")
		})
		return "/api/v1/me/mcp-write/enable", nil
	}},
	"POST /api/v1/me/mcp-write/disable": {kind: isoOwn, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/me/mcp-write/disable", nil
	}},
	"GET /api/v1/mcp/catalog": {kind: isoOwn, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/mcp/catalog", nil
	}},
	"GET /api/v1/mcp/access": {kind: isoOwn, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/mcp/access", nil
	}},

	"POST /api/v1/devices/{id}/lock": itemFixture(func(w *isolationWorld) string { return "/api/v1/devices/" + w.globexDevice + "/lock" },
		map[string]any{"confirm_hostname": "x"}),
	"POST /api/v1/devices/{id}/destroy": itemFixture(func(w *isolationWorld) string { return "/api/v1/devices/" + w.globexDevice + "/destroy" },
		map[string]any{"confirm_hostname": "x"}),
	"GET /api/v1/settings/approvals": {kind: isoOwn, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/settings/approvals", nil
	}},
	"PUT /api/v1/settings/approvals": {kind: isoOwn, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/settings/approvals", map[string]any{"four_eyes_enabled": false}
	}},
	"GET /api/v1/change-requests": {kind: isoList, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/change-requests?page_size=100", nil
	}},
	// acme has four-eyes off: a request naming globex's profile is refused before its target is read.
	"POST /api/v1/change-requests": {kind: isoOwnRefused, refusal: "invalid_state", request: func(_ *testing.T, w *isolationWorld) (string, any) {
		return "/api/v1/change-requests", map[string]any{"operation": "updatePermissionProfile",
			"path_params": map[string]string{"id": w.globexProfile}, "body": map[string]any{"class": "full"}, "reason": "isolation"}
	}},
	"GET /api/v1/change-requests/{id}": itemFixture(func(w *isolationWorld) string {
		return "/api/v1/change-requests/" + w.globexChangeRequest
	}, nil),
	"POST /api/v1/change-requests/{id}/approve": itemFixture(func(w *isolationWorld) string {
		return "/api/v1/change-requests/" + w.globexChangeRequest + "/approve"
	}, nil),
	"POST /api/v1/change-requests/{id}/reject": itemFixture(func(w *isolationWorld) string {
		return "/api/v1/change-requests/" + w.globexChangeRequest + "/reject"
	}, map[string]any{"reason": "isolation"}),
	"POST /api/v1/change-requests/{id}/cancel": itemFixture(func(w *isolationWorld) string {
		return "/api/v1/change-requests/" + w.globexChangeRequest + "/cancel"
	}, nil),
	"GET /api/v1/revocation-requests": {kind: isoList, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/revocation-requests?page_size=100", nil
	}},
	"POST /api/v1/revocation-requests/{id}/approve": itemFixture(func(w *isolationWorld) string {
		return "/api/v1/revocation-requests/" + w.globexRevocation + "/approve"
	}, map[string]any{"confirm_hostname": "x"}),
	"POST /api/v1/revocation-requests/{id}/reject": itemFixture(func(w *isolationWorld) string {
		return "/api/v1/revocation-requests/" + w.globexRevocation + "/reject"
	}, map[string]any{"confirm_hostname": "x"}),
	"POST /api/v1/revocation-requests/{id}/cancel": itemFixture(func(w *isolationWorld) string {
		return "/api/v1/revocation-requests/" + w.globexRevocation + "/cancel"
	}, map[string]any{"confirm_hostname": "x"}),

	"GET /api/v1/devices/{id}/disk": itemFixture(func(w *isolationWorld) string { return "/api/v1/devices/" + w.globexDevice + "/disk" }, nil),
	"POST /api/v1/devices/{id}/disk/recovery-key": itemFixture(func(w *isolationWorld) string {
		return "/api/v1/devices/" + w.globexDevice + "/disk/recovery-key"
	}, map[string]any{"confirm_hostname": "x"}),
	"POST /api/v1/devices/{id}/disk/header": itemFixture(func(w *isolationWorld) string { return "/api/v1/devices/" + w.globexDevice + "/disk/header" },
		map[string]any{"confirm_hostname": "x"}),
	"POST /api/v1/devices/{id}/diagnostics": itemFixture(func(w *isolationWorld) string { return "/api/v1/devices/" + w.globexDevice + "/diagnostics" },
		map[string]string{"reason": "acme isolation"}),
	"GET /api/v1/devices/{id}/diagnostics": itemFixture(func(w *isolationWorld) string { return "/api/v1/devices/" + w.globexDevice + "/diagnostics" }, nil),
	"GET /api/v1/diagnostics": {kind: isoList, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/diagnostics?page_size=100", nil
	}},
	"GET /api/v1/diagnostics/{id}":          diagnosticsFixture(""),
	"GET /api/v1/diagnostics/{id}/download": diagnosticsFixture("/download"),
	"POST /api/v1/diagnostics/{id}/purge":   diagnosticsFixture("/purge"),
	"POST /api/v1/autoinstall": {kind: isoItem, request: func(_ *testing.T, w *isolationWorld) (string, any) {
		return "/api/v1/autoinstall", autoinstallBody(w.globexEnrollment, "26.04")
	}},

	"PUT /api/v1/devices/{id}/login-assignment": itemFixture(func(w *isolationWorld) string { return "/api/v1/devices/" + w.globexDevice + "/login-assignment" },
		map[string]any{"users": []string{}, "groups": []string{}}),
	"POST /api/v1/devices/{id}/suspend-logins": itemFixture(func(w *isolationWorld) string { return "/api/v1/devices/" + w.globexDevice + "/suspend-logins" }, nil),
	"POST /api/v1/devices/{id}/resume-logins":  itemFixture(func(w *isolationWorld) string { return "/api/v1/devices/" + w.globexDevice + "/resume-logins" }, nil),
	"GET /api/v1/devices/{id}/effective-sudo":  itemFixture(func(w *isolationWorld) string { return "/api/v1/devices/" + w.globexDevice + "/effective-sudo" }, nil),
	"GET /api/v1/devices/{id}/commands":        itemFixture(func(w *isolationWorld) string { return "/api/v1/devices/" + w.globexDevice + "/commands" }, nil),
	"GET /api/v1/devices/{id}/local-admin":     itemFixture(func(w *isolationWorld) string { return "/api/v1/devices/" + w.globexDevice + "/local-admin" }, nil),
	// alice has a step-up (TestOrganizationIsolation), so the reveal reaches the device lookup.
	"POST /api/v1/devices/{id}/local-admin/reveal": itemFixture(func(w *isolationWorld) string {
		return "/api/v1/devices/" + w.globexDevice + "/local-admin/reveal"
	}, map[string]any{"confirm_hostname": "x"}),
	"POST /api/v1/devices/{id}/local-admin/rotate": itemFixture(func(w *isolationWorld) string {
		return "/api/v1/devices/" + w.globexDevice + "/local-admin/rotate"
	}, nil),

	"GET /api/v1/devices/{id}/software":        itemFixture(func(w *isolationWorld) string { return "/api/v1/devices/" + w.globexDevice + "/software" }, nil),
	"GET /api/v1/devices/{id}/vulnerabilities": itemFixture(func(w *isolationWorld) string { return "/api/v1/devices/" + w.globexDevice + "/vulnerabilities" }, nil),
	"GET /api/v1/devices/{id}/config-status":   itemFixture(func(w *isolationWorld) string { return "/api/v1/devices/" + w.globexDevice + "/config-status" }, nil),
	"GET /api/v1/devices/{id}/bundles":         itemFixture(func(w *isolationWorld) string { return "/api/v1/devices/" + w.globexDevice + "/bundles" }, nil),
	"GET /api/v1/config-status": {kind: isoList, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/config-status?page_size=100", nil
	}},
	"GET /api/v1/software": {kind: isoList, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/software?page_size=100", nil
	}},
	"GET /api/v1/vulnerabilities": {kind: isoList, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/vulnerabilities?page_size=100", nil
	}},
	"GET /api/v1/vulnerabilities/summary": {kind: isoOwn, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/vulnerabilities/summary", nil
	}},
	"GET /api/v1/vulnerabilities/{cve}/devices": itemFixture(func(w *isolationWorld) string { return "/api/v1/vulnerabilities/" + w.globexCVE + "/devices" }, nil),

	"GET /api/v1/settings/updates": {kind: isoOwn, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/settings/updates", nil
	}},
	"PUT /api/v1/settings/updates": {kind: isoOwn, request: func(t *testing.T, w *isolationWorld) (string, any) {
		return "/api/v1/settings/updates", currentUpdateSettings(t, w.alice)
	}},
	"GET /api/v1/settings/reboot": {kind: isoOwn, request: func(*testing.T, *isolationWorld) (string, any) {
		return rebootSettingsPath, nil
	}},
	"PUT /api/v1/settings/reboot": {kind: isoOwn, request: func(t *testing.T, w *isolationWorld) (string, any) {
		return rebootSettingsPath, currentRebootSettings(t, w.alice)
	}},
	"GET /api/v1/device-groups/{id}/reboot-policy": itemFixture(func(w *isolationWorld) string {
		return rebootGroupPath(w.globexRequestGroup)
	}, nil),
	"PUT /api/v1/device-groups/{id}/reboot-policy": itemFixture(func(w *isolationWorld) string {
		return rebootGroupPath(w.globexRequestGroup)
	}, rebootBody("notify", 7)),
	"DELETE /api/v1/device-groups/{id}/reboot-policy": itemFixture(func(w *isolationWorld) string {
		return rebootGroupPath(w.globexRequestGroup)
	}, nil),
	"GET /api/v1/settings/desktop": {kind: isoOwn, request: func(*testing.T, *isolationWorld) (string, any) {
		return desktopSettingsPath, nil
	}},
	"PUT /api/v1/settings/desktop": {kind: isoOwn, request: func(t *testing.T, w *isolationWorld) (string, any) {
		return desktopSettingsPath, currentDesktopSettings(t, w.alice)
	}},
	"GET /api/v1/device-groups/{id}/desktop-policy": itemFixture(func(w *isolationWorld) string {
		return desktopGroupPath(w.globexRequestGroup)
	}, nil),
	"PUT /api/v1/device-groups/{id}/desktop-policy": itemFixture(func(w *isolationWorld) string {
		return desktopGroupPath(w.globexRequestGroup)
	}, desktopBody(5)),
	"DELETE /api/v1/device-groups/{id}/desktop-policy": itemFixture(func(w *isolationWorld) string {
		return desktopGroupPath(w.globexRequestGroup)
	}, nil),
	"GET /api/v1/settings/rollout": {kind: isoOwn, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/settings/rollout", nil
	}},
	"PUT /api/v1/settings/rollout": {kind: isoOwn, request: func(t *testing.T, w *isolationWorld) (string, any) {
		return "/api/v1/settings/rollout", currentRolloutSettings(t, w.alice)
	}},
	"GET /api/v1/settings/privacy": {kind: isoOwn, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/settings/privacy", nil
	}},
	"PUT /api/v1/settings/privacy": {kind: isoOwn, request: func(t *testing.T, w *isolationWorld) (string, any) {
		return "/api/v1/settings/privacy", currentPrivacySettings(t, w.alice)
	}},
	"GET /api/v1/settings/patch-sla": {kind: isoOwn, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/settings/patch-sla", nil
	}},
	"PUT /api/v1/settings/patch-sla": {kind: isoOwn, request: func(t *testing.T, w *isolationWorld) (string, any) {
		return "/api/v1/settings/patch-sla", currentPatchSLA(t, w.alice)
	}},
	"GET /api/v1/settings/baseline": {kind: isoOwn, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/settings/baseline", nil
	}},
	"PUT /api/v1/settings/baseline": {kind: isoOwn, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/settings/baseline", map[string]any{"enabled": false, "exceptions": []any{}}
	}},
	"GET /api/v1/baseline": {kind: isoOwn, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/baseline", nil
	}},
	"GET /api/v1/baseline/{key}/devices": {kind: isoList, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/baseline/" + isolationBaselineKey + "/devices?page_size=100", nil
	}},
	"GET /api/v1/devices/{id}/baseline": itemFixture(func(w *isolationWorld) string { return "/api/v1/devices/" + w.globexDevice + "/baseline" }, nil),
	"GET /api/v1/package-holds": {kind: isoList, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/package-holds?page_size=100", nil
	}},
	"POST /api/v1/package-holds": {kind: isoOwn, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/package-holds", map[string]any{"package": "acme-iso-" + uniqueSuffix()}
	}},
	"GET /api/v1/package-holds/{id}": itemFixture(func(w *isolationWorld) string { return "/api/v1/package-holds/" + w.globexHold }, nil),
	"PATCH /api/v1/package-holds/{id}": itemFixture(func(w *isolationWorld) string { return "/api/v1/package-holds/" + w.globexHold },
		map[string]any{"version": nil, "reason": ""}),
	"DELETE /api/v1/package-holds/{id}": itemFixture(func(w *isolationWorld) string { return "/api/v1/package-holds/" + w.globexHold }, nil),
	"POST /api/v1/devices/{id}/install-now": itemFixture(func(w *isolationWorld) string {
		return "/api/v1/devices/" + w.globexDevice + "/install-now"
	}, map[string]any{"packages": []string{"htop"}}),
	"POST /api/v1/device-groups/{id}/install-now": itemFixture(func(w *isolationWorld) string {
		return "/api/v1/device-groups/" + w.globexDeviceGroup + "/install-now"
	}, map[string]any{"packages": []string{"htop"}}),
	"GET /api/v1/attention": {kind: isoList, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/attention?page_size=100", nil
	}},
	"GET /api/v1/devices/{id}/updates": itemFixture(func(w *isolationWorld) string { return "/api/v1/devices/" + w.globexDevice + "/updates" }, nil),

	"GET /api/v1/permission-profiles": {kind: isoList, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/permission-profiles?page_size=100", nil
	}},
	"POST /api/v1/permission-profiles": {kind: isoOwn, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/permission-profiles", map[string]any{"name": "acme-iso " + uniqueSuffix(), "class": "none"}
	}},
	// The preview evaluates only the class and commands it is given and reads no organization data (plan M8x decision
	// 40), so it has no globex resource to address: alice previews globex's profile commands and the answer must
	// still carry no globex ID.
	"GET /api/v1/permission-profiles/root-equivalence": {kind: isoOwn, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/permission-profiles/root-equivalence?" + url.Values{"class": {"restricted"},
			"command": {"/usr/bin/systemctl restart globex.service"}}.Encode(), nil
	}},
	"GET /api/v1/permission-profiles/{id}":    itemFixture(func(w *isolationWorld) string { return "/api/v1/permission-profiles/" + w.globexProfile }, nil),
	"PATCH /api/v1/permission-profiles/{id}":  itemFixture(func(w *isolationWorld) string { return "/api/v1/permission-profiles/" + w.globexProfile }, map[string]any{"class": "full"}),
	"DELETE /api/v1/permission-profiles/{id}": itemFixture(func(w *isolationWorld) string { return "/api/v1/permission-profiles/" + w.globexProfile }, nil),

	"GET /api/v1/profile-assignments": {kind: isoList, request: func(*testing.T, *isolationWorld) (string, any) {
		return "/api/v1/profile-assignments?page_size=100", nil
	}},
	"POST /api/v1/profile-assignments": {kind: isoOwn, request: func(t *testing.T, w *isolationWorld) (string, any) {
		res := call(t, w.alice, http.MethodPost, "/api/v1/permission-profiles", map[string]any{"name": "acme-iso " + uniqueSuffix(), "class": "none"})
		expectStatus(t, res, http.StatusCreated, "")
		return "/api/v1/profile-assignments", map[string]any{"profile_id": createdID(t, w.alice, "/api/v1/permission-profiles", res), "subject_type": "global"}
	}},
	"GET /api/v1/profile-assignments/{id}":    itemFixture(func(w *isolationWorld) string { return "/api/v1/profile-assignments/" + w.globexAssignment }, nil),
	"PATCH /api/v1/profile-assignments/{id}":  itemFixture(func(w *isolationWorld) string { return "/api/v1/profile-assignments/" + w.globexAssignment }, map[string]any{"device_group_id": nil}),
	"DELETE /api/v1/profile-assignments/{id}": itemFixture(func(w *isolationWorld) string { return "/api/v1/profile-assignments/" + w.globexAssignment }, nil),
}

// listParents resolves the parent ID of collection GETs below an item (path with {id}): the globex parent whose
// data carol finds and alice must get 404 for.
var listParents = map[string]func(w *isolationWorld) string{
	"/api/v1/device-groups/{id}/devices":            func(w *isolationWorld) string { return w.globexDeviceGroup },
	"/api/v1/user-groups/{id}/members":              func(w *isolationWorld) string { return w.globexUserGroup },
	"/api/v1/devices/{id}/commands":                 func(w *isolationWorld) string { return w.globexDevice },
	"/api/v1/devices/{id}/handovers":                func(w *isolationWorld) string { return w.globexHandoverDevice },
	"/api/v1/devices/{id}/software":                 func(w *isolationWorld) string { return w.globexDevice },
	"/api/v1/devices/{id}/managed-software":         func(w *isolationWorld) string { return w.globexDevice },
	"/api/v1/software-catalog/{id}/devices":         func(w *isolationWorld) string { return w.globexEntry },
	"/api/v1/users/{id}/software":                   func(w *isolationWorld) string { return w.globexSoftwareUser },
	"/api/v1/devices/{id}/vulnerabilities":          func(w *isolationWorld) string { return w.globexDevice },
	"/api/v1/devices/{id}/config-status":            func(w *isolationWorld) string { return w.globexDevice },
	"/api/v1/devices/{id}/bundles":                  func(w *isolationWorld) string { return w.globexDevice },
	"/api/v1/config-rollouts/{id}/devices":          func(w *isolationWorld) string { return w.globexRollout },
	"/api/v1/vulnerabilities/{cve}/devices":         func(w *isolationWorld) string { return w.globexCVE },
	"/api/v1/users/{id}/devices":                    func(w *isolationWorld) string { return w.globexUser },
	"/api/v1/devices/{id}/logins":                   func(w *isolationWorld) string { return w.globexDevice },
	"/api/v1/devices/{id}/diagnostics":              func(w *isolationWorld) string { return w.globexDevice },
	"/api/v1/devices/{id}/baseline":                 func(w *isolationWorld) string { return w.globexDevice },
	"/api/v1/network/wireguard-profiles/{id}/peers": func(w *isolationWorld) string { return w.globexWireGuard },
}

// isolationBaselineKey is the baseline check of the gate's seeded results; the key is a catalog value, not an
// organization's resource, so alice lists her own (empty) results for it.
const isolationBaselineKey = "bl_secure_boot_enabled"

// listCatalogParams resolve the catalog key of a collection GET that is not below a resource of an organization.
var listCatalogParams = map[string]string{"/api/v1/baseline/{key}/devices": isolationBaselineKey}

func fixtureKey(method, path string) string { return strings.ToUpper(method) + " " + path }

// listIsolationQueries holds, for every collection GET below /api/v1/, searches and filters that find globex data
// when carol runs them; alice running them must never see it (plan M0.2 step 2, AC5). The gate fails when the
// contract has a collection GET without an entry here.
var listIsolationQueries = map[string][]url.Values{
	"/api/v1/config-secrets": {{"q": {"globex-iso"}}, {"sort": {"-updated_at"}, "page_size": {"100"}}},
	"/api/v1/device-groups": {
		{"q": {"globex isolation"}},
		{"q": {"isolation"}, "sort": {"-created_at"}, "page_size": {"100"}},
	},
	// The worker takes globex's snapshot of the day like acme's; a day range must show alice her own. The hash search
	// is in listIsolationDynamicQueries: a hash is known only once the snapshot exists.
	"/api/v1/compliance/snapshots": {
		{"from": {isolationVerifyDay}, "sort": {"day"}, "page_size": {"100"}},
	},
	"/api/v1/audit-events": {
		{"q": {"globex isolation"}},
		{"q": {"carol"}},
		{"code": {"device_group.created"}, "page_size": {"100"}},
		{"outcome": {"success"}, "actor_type": {"admin"}, "page_size": {"100"}},
		// Not "device_group", and successes only: acme's own failed attempts on globex IDs (the item checks above, also
		// the software assignment and catalog ones) are acme events that carry the ID alice sent.
		{"q": {"created"}, "outcome": {"success"}, "sort": {"-code"}, "page_size": {"100"}},
	},
	"/api/v1/enrollment-tokens": {
		{"q": {"globex isolation"}},
		{"sort": {"-expires_at"}, "page_size": {"100"}},
	},
	"/api/v1/devices": {
		{"q": {"globex-iso"}},
		{"state": {"active"}, "sort": {"-last_contact_at"}, "page_size": {"100"}},
		{"contact": {"never", "ok"}, "page_size": {"100"}},
		{"security_updates": {"overdue"}, "page_size": {"100"}},
	},
	"/api/v1/change-sets": {
		{"q": {"carol"}},
		{"source": {"session"}, "sort": {"applied_at"}, "page_size": {"100"}},
		{"rollout": {"immediate"}, "page_size": {"100"}},
	},
	"/api/v1/config-rollouts": {
		{"q": {"carol"}},
		{"status": {"completed"}, "sort": {"status"}, "page_size": {"100"}},
	},
	"/api/v1/config-rollouts/{id}/devices": {
		{"q": {"globex-iso"}},
		{"in_wave": {"true"}, "sort": {"-report_outcome"}, "page_size": {"100"}},
	},
	"/api/v1/api-tokens": {
		{"q": {"globex-iso"}},
		{"status": {"active"}, "sort": {"-created_at"}, "page_size": {"100"}},
	},
	"/api/v1/managed-files": {{"q": {"globex-iso"}}},
	"/api/v1/notification-destinations": {
		{"q": {"globex-iso"}},
		{"type": {"webhook"}, "enabled": {"true"}, "sort": {"-created_at"}, "page_size": {"100"}},
	},
	"/api/v1/findings": {
		{"q": {"globex-iso"}},
		{"kind": {"tamper"}, "status": {"open"}, "sort": {"-opened_at"}, "page_size": {"100"}},
	},
	"/api/v1/accounts": {
		{"q": {"carol"}},
		{"role": {"org_admin"}, "sort": {"username"}, "page_size": {"100"}},
	},
	"/api/v1/managed-units":              {{"q": {"globex-iso"}}},
	"/api/v1/package-holds":              {{"q": {"globex-iso"}}, {"sort": {"-created_at"}, "page_size": {"100"}}},
	"/api/v1/software-sources":           {{"q": {"globex-iso"}}, {"sort": {"-updated_at"}, "page_size": {"100"}}},
	"/api/v1/network/ca-certificates":    {{"q": {"globex-iso"}}, {"sort": {"-updated_at"}, "page_size": {"100"}}},
	"/api/v1/network/wifi-profiles":      {{"q": {"globex-iso"}}, {"sort": {"-ssid"}, "page_size": {"100"}}},
	"/api/v1/network/wireguard-profiles": {{"q": {"globex-iso"}}, {"sort": {"-updated_at"}, "page_size": {"100"}}},
	"/api/v1/network/wireguard-profiles/{id}/peers": {{"q": {"globex-iso"}}, {"status": {"active"}, "sort": {"-hostname"},
		"page_size": {"100"}}},
	"/api/v1/software-packages": {{"q": {"globex-iso"}}, {"architecture": {"amd64"}, "sort": {"-uploaded_at"}, "page_size": {"100"}}},
	"/api/v1/software-catalog": {
		{"q": {"globex-iso"}},
		{"sort": {"-updated_at"}, "page_size": {"100"}},
		{"category": {"globex-iso"}},
	},
	"/api/v1/software-assignments": {{"q": {"globex-iso"}}, {"intent": {"hold"}, "sort": {"intent"}, "page_size": {"100"}}},
	// globex's waiting Destroy (seedGlobexDevices) is a revocation_pending condition.
	"/api/v1/attention":                  {{"q": {"globex-iso"}}, {"kind": {"revocation_pending"}, "page_size": {"100"}}},
	"/api/v1/attention/devices":          {{"q": {"globex-iso"}}, {"kind": {"revocation_pending"}, "sort": {"hostname"}, "page_size": {"100"}}},
	"/api/v1/device-groups/{id}/devices": {{"q": {"globex-iso"}}, {"state": {"active"}}},
	"/api/v1/users":                      {{"q": {"globex-iso"}}, {"source": {"local"}, "sort": {"-created_at"}, "page_size": {"100"}}},
	"/api/v1/user-groups":                {{"q": {"globex-iso"}}},
	"/api/v1/user-offboardings":          {{"q": {"globex-iso"}}, {"state": {"completed"}, "sort": {"-created_at"}, "page_size": {"100"}}},
	"/api/v1/user-groups/{id}/members":   {{"q": {"globex-iso"}}, {"source": {"local"}}},
	"/api/v1/permission-profiles":        {{"q": {"globex-iso"}}, {"class": {"restricted"}, "page_size": {"100"}}},
	"/api/v1/profile-assignments":        {{"q": {"globex-iso"}}, {"subject_type": {"group"}, "page_size": {"100"}}},
	// Upstream groups with a member of the organization only (plan M3b decision 1): the globex-only group of
	// seedGlobexUpstream is carol's, never alice's.
	"/api/v1/upstream-groups":               {{"q": {"globex-iso"}}, {"page_size": {"100"}}},
	"/api/v1/devices/{id}/commands":         {{"q": {"rotate"}}, {"type": {"rotate_admin_password"}, "status": {"pending", "delivered"}}},
	"/api/v1/devices/{id}/handovers":        {{"q": {"globex isolation"}}, {"sort": {"created_at"}}, {"sort": {"-created_at"}, "page_size": {"100"}}},
	"/api/v1/software":                      {{"q": {"globex-iso"}}, {"has_vulnerabilities": {"true"}, "page_size": {"100"}}},
	"/api/v1/vulnerabilities":               {{"q": {"CVE-2099"}, "page_size": {"100"}}, {"severity": {"high"}, "page_size": {"100"}}},
	"/api/v1/devices/{id}/software":         {{"q": {"globex-iso"}}},
	"/api/v1/devices/{id}/managed-software": {{"q": {"globex-iso"}}, {"intent": {"hold"}, "sort": {"-reported_at"}, "page_size": {"100"}}},
	"/api/v1/software-catalog/{id}/devices": {{"sort": {"-state"}, "page_size": {"100"}}, {"sort": {"reported_at"}}},
	// globexEntry offered to globexSoftwareUser (seedGlobexUserSoftware).
	"/api/v1/users/{id}/software": {{"q": {"globex-iso"}}, {"intent": {"available"}, "sort": {"-intent"}}},
	// the flatpak_forbidden warnings of a globex device (seedGlobexCompileWarning).
	"/api/v1/compile-warnings": {{"q": {"globex-iso"}, "page_size": {"100"}}, {"code": {"flatpak_forbidden"}, "page_size": {"100"}}},
	// the open request of a globex user (seedGlobexSoftwareRequest).
	"/api/v1/software-requests":             {{"q": {"globex-iso"}}, {"state": {"requested"}, "sort": {"-requested_at"}, "page_size": {"100"}}},
	"/api/v1/devices/{id}/vulnerabilities":  {{"q": {"globex-iso"}}, {"severity": {"high"}}},
	"/api/v1/devices/{id}/config-status":    {{"q": {"globex-iso"}}, {"status": {"failed", "pending"}}},
	"/api/v1/devices/{id}/bundles":          {{"outcome": {"applied", "none"}}},
	"/api/v1/config-status":                 {{"q": {"globex-iso"}, "page_size": {"100"}}, {"status": {"failed"}, "page_size": {"100"}}},
	"/api/v1/vulnerabilities/{cve}/devices": {{"q": {"globex-iso"}}},
	// globex's baseline is on with one failing result on globexDevice (seedGlobexBaseline).
	"/api/v1/baseline/{key}/devices": {{"result": {"failing"}, "page_size": {"100"}}, {"sort": {"-failing_since"}}},
	"/api/v1/devices/{id}/baseline":  {{"q": {"secure"}}, {"sort": {"-severity"}}},
	// globex's open change request (seedGlobexChangeRequest).
	"/api/v1/change-requests": {{"q": {"globex-iso"}}, {"state": {"requested"}, "operation": {"updatePermissionProfile"}, "page_size": {"100"}}},
	"/api/v1/revocation-requests": {
		{"q": {"globex-iso"}},
		{"action": {"destroy"}, "status": {"requested"}, "page_size": {"100"}},
	},
	// globexUser owns globexDevice (seedGlobexOwnersAndLogins), which reported one session start (seedGlobexLogin).
	"/api/v1/users/{id}/devices":  {{"q": {"globex-iso"}}, {"sort": {"-last_contact_at"}}},
	"/api/v1/devices/{id}/logins": {{"q": {"globex-iso"}}, {"sort": {"username"}}},
	// globex's verification run of a day without manifest (seedGlobexVerificationRun).
	"/api/v1/audit/verification-runs": {
		{"q": {isolationVerifyDay + ": no manifest"}, "page_size": {"100"}},
		{"trigger": {"cli"}, "ok": {"false"}, "sort": {"-started_at"}, "page_size": {"100"}},
	},
	// globex's evidence export (seedGlobexExport).
	"/api/v1/audit/exports": {
		{"q": {"globex-iso"}, "page_size": {"100"}},
		{"status": {"pending", "running", "ready", "failed", "expired"}, "sort": {"-requested_at"}, "page_size": {"100"}},
	},
	// globex's requested diagnostics bundle (seedGlobexDiagnostics): its host name and carol as the requester.
	"/api/v1/diagnostics": {
		{"q": {"globex-iso"}, "page_size": {"100"}},
		{"q": {"carol"}, "state": {"requested"}, "sort": {"-requested_at"}, "page_size": {"100"}},
	},
	"/api/v1/devices/{id}/diagnostics": {{"state": {"requested"}, "sort": {"state"}, "page_size": {"100"}}},
	// globex's sealed current day (seedGlobexManifest); the manifest's object key carries the globex ID.
	"/api/v1/audit/manifests": {
		{"q": {"manifests"}, "page_size": {"100"}},
		{"from": {isolationVerifyDay}, "sort": {"-day"}, "page_size": {"100"}},
	},
}

// currentLoginSettings returns acme's login settings as an update body (unchanged values).
func currentLoginSettings(t *testing.T, p *env.Portal) map[string]any {
	t.Helper()
	res := call(t, p, http.MethodGet, "/api/v1/settings/login", nil)
	expectStatus(t, res, http.StatusOK, "")
	var s map[string]any
	if err := res.JSON(&s); err != nil {
		t.Fatal(err)
	}
	delete(s, "updated_at")
	return s
}

func sendSessionLogins(t *testing.T, d *devicesim.Device, seq int64, user string, at ...time.Time) {
	t.Helper()
	var events []protocol.Event
	for i, a := range at {
		data, _ := json.Marshal(protocol.SessionLogin{Username: user, At: a})
		events = append(events, protocol.Event{EventSeq: seq + int64(i), Type: protocol.EventSessionLogin, OccurredAt: a, Data: data})
	}
	res, err := d.SendEvents(testContext(t, time.Minute), events)
	if err != nil || res.Status != http.StatusAccepted && res.Status != http.StatusOK {
		t.Fatalf("send events: %v %d", err, res.Status)
	}
}

func putLoginHistory(t *testing.T, p *env.Portal, enabled bool, days int) env.Response {
	t.Helper()
	s := currentLoginSettings(t, p)
	s["login_history_enabled"], s["login_history_days"] = enabled, days
	return call(t, p, http.MethodPut, "/api/v1/settings/login", s)
}

// currentUpdateSettings returns acme's update settings as an update body (unchanged values).
func currentUpdateSettings(t *testing.T, p *env.Portal) map[string]any {
	t.Helper()
	res := call(t, p, http.MethodGet, "/api/v1/settings/updates", nil)
	expectStatus(t, res, http.StatusOK, "")
	var s map[string]any
	if err := res.JSON(&s); err != nil {
		t.Fatal(err)
	}
	delete(s, "updated_at")
	return s
}

// currentPrivacySettings returns acme's privacy settings as an update body (unchanged values).
func currentPrivacySettings(t *testing.T, p *env.Portal) map[string]any {
	t.Helper()
	res := call(t, p, http.MethodGet, "/api/v1/settings/privacy", nil)
	expectStatus(t, res, http.StatusOK, "")
	var s map[string]any
	if err := res.JSON(&s); err != nil {
		t.Fatal(err)
	}
	delete(s, "updated_at")
	return s
}

// listSeeds seed globex data of a collection GET right before the gate checks it: data the development stack's
// retention purges within minutes.
var listSeeds = map[string]func(t *testing.T, w *isolationWorld){
	"/api/v1/devices/{id}/logins":                   seedGlobexLogin,
	"/api/v1/user-offboardings":                     seedGlobexFreshOffboarding,
	"/api/v1/devices/{id}/bundles":                  seedGlobexBundleVersion,
	"/api/v1/audit/verification-runs":               seedGlobexVerificationRun,
	"/api/v1/audit/manifests":                       seedGlobexManifest,
	"/api/v1/audit/exports":                         seedGlobexExport,
	"/api/v1/diagnostics":                           seedGlobexDiagnostics,
	"/api/v1/devices/{id}/diagnostics":              seedGlobexDiagnostics,
	"/api/v1/users/{id}/software":                   seedGlobexUserSoftware,
	"/api/v1/compile-warnings":                      seedGlobexCompileWarning,
	"/api/v1/compliance/snapshots":                  seedGlobexSnapshotHash,
	"/api/v1/network/wireguard-profiles/{id}/peers": seedGlobexWireGuardPeer,
}

// seedGlobexWireGuardPeer enrolls a further globex device into globex's device group and makes it a peer of globex's
// WireGuard profile (PDK-1345): it reports a key until carol's peer list shows it active. globexDevice cannot be the
// peer: its pending Destroy request (globexRevocation) blocks it in every WireGuard profile (plan M22 decision 58), so
// its keys are ignored. Once per gate.
func seedGlobexWireGuardPeer(t *testing.T, w *isolationWorld) {
	t.Helper()
	if w.globexPeerDevice != "" {
		return
	}
	dev, s := enroll(t, w.globexEnrollment, "globex-iso-wg-"+uniqueSuffix())
	if s.Status != "active" {
		t.Fatalf("globex WireGuard device enrollment %+v", s)
	}
	w.globexPeerDevice = dev.DeviceID
	w.globexIDs = append(w.globexIDs, w.globexPeerDevice)
	res := call(t, w.carol, http.MethodPut, "/api/v1/devices/"+dev.DeviceID+"/groups", map[string]any{"device_group_ids": []string{w.globexDeviceGroup}})
	expectStatus(t, res, http.StatusOK, "")
	reportWireGuardKey(t, w.carol, dev, networkWireGuard+"/"+w.globexWireGuard, wgDeviceKey(0x5a), 1,
		func(r wgPeer) bool { return r.Status == "active" })
}

// seedGlobexSnapshotHash reads the hash of a snapshot of globex, which the worker takes on its own round (at start and
// every 15 minutes), so that the hash search runs on a value of globex's data instead of a guess.
func seedGlobexSnapshotHash(t *testing.T, w *isolationWorld) {
	t.Helper()
	waitOSV(t, "a compliance snapshot of globex", 17*time.Minute, 15*time.Second, func() bool {
		res := call(t, w.carol, http.MethodGet, "/api/v1/compliance/snapshots?page_size=10", nil)
		expectStatus(t, res, http.StatusOK, "")
		var page struct {
			Items []complianceSnapshotRow `json:"items"`
		}
		if err := res.JSON(&page); err != nil {
			t.Fatal(err)
		}
		if len(page.Items) == 0 {
			return false
		}
		w.globexSnapshotHash = page.Items[0].MetricsSHA256
		return w.globexSnapshotHash != ""
	})
}

// seedGlobexUserSoftware offers globexEntry to a new globex user who owns no device, so no globex bundle changes (plan
// M13b decision 6, PDK-806).
func seedGlobexUserSoftware(t *testing.T, w *isolationWorld) {
	t.Helper()
	w.globexSoftwareUser, _ = localUserIn(t, w.carol, "globex-iso", "globex.test")
	w.globexIDs = append(w.globexIDs, w.globexSoftwareUser)
	res := call(t, w.carol, http.MethodPost, softwareAssignments, map[string]any{
		"catalog_entry_id": w.globexEntry, "user_id": w.globexSoftwareUser, "intent": "available",
	})
	expectStatus(t, res, http.StatusCreated, "")
	assignment := responseID(t, res).String()
	w.globexIDs = append(w.globexIDs, assignment)
	deleteOnCleanup(t, w.carol, softwareAssignments+"/"+assignment)
}

// seedGlobexCompileWarning makes the compiler record flatpak_forbidden for a new globex device of its own group (architect
// decisions A10-9 and A10-10, PDK-806): an available Flatpak application and a forbid of the flatpak package in that group.
// The other globex fixtures keep their bundles.
func seedGlobexCompileWarning(t *testing.T, w *isolationWorld) {
	t.Helper()
	renew := func(t *testing.T) { stepUp(t, w.carol, env.Carol, true) }
	renew(t)
	res := call(t, w.carol, http.MethodPost, softwareSources, flatpakSourceBody("globex-iso"))
	expectStatus(t, res, http.StatusCreated, "")
	source := responseID(t, res).String()
	w.globexIDs = append(w.globexIDs, source)
	deleteSourceOnCleanup(t, w.carol, renew, softwareSources+"/"+source)
	group := namedGroup(t, w.carol, "globex-iso compile warnings")
	d := activeDevice(t, w.carol, group, "globex-iso-cw-"+uniqueSuffix())
	d.SchemaVersions = []int{bundle.SchemaVersion, bundle.SchemaVersion2}
	w.globexIDs = append(w.globexIDs, group, d.DeviceID)
	ref := "org.paddock.GlobexIso" + uniqueSuffix()
	app := gateEntry(t, w.carol, source, flatpakRef(ref, "system"))
	runtime := gateEntry(t, w.carol, "", packageRef("ubuntu", "*", "flatpak"))
	w.globexIDs = append(w.globexIDs, app, runtime)
	for _, a := range []map[string]any{
		{"catalog_entry_id": app, "device_group_id": group, "intent": "available"},
		{"catalog_entry_id": runtime, "device_group_id": group, "intent": "forbid"},
	} {
		res := call(t, w.carol, http.MethodPost, softwareAssignments, a)
		expectStatus(t, res, http.StatusCreated, "")
		w.globexIDs = append(w.globexIDs, createdID(t, w.carol, softwareAssignments, res))
	}
	latestBundle(t, d, 2*time.Minute, func(b *bundle.Bundle) bool {
		return b.Software != nil && slices.ContainsFunc(b.Software.Packages, func(p bundle.SoftwarePackage) bool {
			return p.Package == "flatpak" && p.Intent == bundle.SoftwareForbid
		})
	})
}

// bundleVersionJump is how far seedGlobexBundleVersion raises the bundle sequence of globexDevice.
const bundleVersionJump = 10

// seedGlobexBundleVersion gives globexDevice a bundle version with at least two digits, which the bundle history
// search needs (its terms have 2 to 100 characters and match the version's digits): a fresh device's versions are
// small, so the device's bundle sequence jumps by bundleVersionJump, as bump-bundle-seq does for every device, and a
// managed file of globex's group makes the compiler publish the next version from the raised sequence. Versions
// are assigned from the sequence, so the new version exceeds the old one by more than bundleVersionJump.
func seedGlobexBundleVersion(t *testing.T, w *isolationWorld) {
	t.Helper()
	if w.globexBundleVersion != 0 {
		return
	}
	before := waitBundleVersion(t, w.carol, w.globexDevice)
	dsn, err := stack.PaddockOwnerDSN()
	if err != nil {
		t.Fatal(err)
	}
	ctx := testContext(t, time.Minute)
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(ctx) }()
	if _, err := conn.Exec(ctx, `UPDATE device SET bundle_seq = bundle_seq + $2 WHERE id = $1`, w.globexDevice, bundleVersionJump); err != nil {
		t.Fatalf("raise the bundle sequence of %s: %v", w.globexDevice, err)
	}
	res := call(t, w.carol, http.MethodPost, "/api/v1/managed-files", map[string]any{
		"path": "/etc/paddock-gates/globex-iso-bundle-" + uniqueSuffix() + ".conf", "content": "globex", "device_group_id": w.globexDeviceGroup,
	})
	expectStatus(t, res, http.StatusCreated, "")
	w.globexIDs = append(w.globexIDs, createdID(t, w.carol, "/api/v1/managed-files", res))
	// The device's bundle_version is the sequence itself, which the jump raised at once: only the history list shows
	// whether the bundle was published.
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(time.Second) {
		// The deadline is checked against the poll's start, as in expectOneEvent (PDK-551, PDK-561).
		polled := time.Now()
		res := call(t, w.carol, http.MethodGet, "/api/v1/devices/"+w.globexDevice+"/bundles?sort=-version&page_size=10", nil)
		expectStatus(t, res, http.StatusOK, "")
		var page struct {
			Items []struct {
				Version int64 `json:"version"`
			} `json:"items"`
		}
		if err := res.JSON(&page); err != nil {
			t.Fatal(err)
		}
		if len(page.Items) > 0 && page.Items[0].Version >= before+bundleVersionJump {
			w.globexBundleVersion = page.Items[0].Version
			return
		}
		if polled.After(deadline) {
			t.Fatalf("the bundle history of globex device %s has no version of %d or more: %s", w.globexDevice, before+bundleVersionJump, res.Body)
		}
	}
}

// seedGlobexExport makes sure globex has an evidence export and adds its ID to the globex IDs: the one of an earlier
// run, or a new one of globex's sealed current day (seedGlobexManifest) requested by carol after a step-up.
func seedGlobexExport(t *testing.T, w *isolationWorld) {
	t.Helper()
	if w.globexExport != "" {
		return
	}
	var page struct {
		Items []struct {
			ID string `json:"id"`
		} `json:"items"`
	}
	res := call(t, w.carol, http.MethodGet, "/api/v1/audit/exports?q=globex-iso&page_size=10", nil)
	expectStatus(t, res, http.StatusOK, "")
	if err := res.JSON(&page); err != nil {
		t.Fatal(err)
	}
	if len(page.Items) > 0 {
		w.globexExport = page.Items[0].ID
	} else {
		seedGlobexManifest(t, w)
		finishOpenExports(t, orgOf(t, w.carol))
		stepUp(t, w.carol, env.Carol, true)
		today := time.Now().UTC().Format(time.DateOnly)
		res := call(t, w.carol, http.MethodPost, "/api/v1/audit/exports",
			map[string]string{"from_day": today, "to_day": today, "purpose": "globex-iso evidence export"})
		expectStatus(t, res, http.StatusAccepted, "")
		w.globexExport = responseID(t, res).String()
	}
	w.globexIDs = append(w.globexIDs, w.globexExport)
}

// acmeSealedDay returns acme's latest sealed day; before acme's first seal it seals acme's days through today with the
// development-only `audit seal --day --org`, as seedGlobexManifest does for globex.
func acmeSealedDay(t *testing.T, w *isolationWorld) string {
	t.Helper()
	var page struct {
		Items []struct {
			Day string `json:"day"`
		} `json:"items"`
	}
	res := call(t, w.alice, http.MethodGet, "/api/v1/audit/manifests?sort=-day&page_size=10", nil)
	expectStatus(t, res, http.StatusOK, "")
	if err := res.JSON(&page); err != nil {
		t.Fatal(err)
	}
	if len(page.Items) > 0 {
		return page.Items[0].Day
	}
	today := time.Now().UTC().Format(time.DateOnly)
	acme := orgOf(t, w.alice)
	if code, out, err := stack.PaddockServer(testContext(t, 2*time.Minute), "audit", "seal", "--day", today, "--org", acme.String()); err != nil || code != 0 {
		t.Fatalf("audit seal for acme: exit %d, %v\n%s", code, err, out)
	}
	return today
}

// finishOpenExports marks the pending and running exports of org as failed, as the audit writer does with a stuck
// export, so that the gate's own requests on the long-lived development stack stay below the limit of open exports.
func finishOpenExports(t *testing.T, org uuid.UUID) {
	t.Helper()
	dsn, err := stack.AuditWriterDSN()
	if err != nil {
		t.Fatal(err)
	}
	ctx := testContext(t, time.Minute)
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(ctx) }()
	if _, err := conn.Exec(ctx, `UPDATE audit_export SET status = 'failed', error = 'finished by the isolation gate'
		WHERE organization_id = $1 AND status IN ('pending', 'running')`, org); err != nil {
		t.Fatalf("finish open exports of %s: %v", org, err)
	}
}

// seedGlobexManifest seals globex's unsealed days through today with the development-only `audit seal --day --org`.
// Events recorded later today are filed under the first unsealed day (ADR 0010 amendment 2026-10-25), so the early
// seal leaves globex's chain intact for the next nightly verification.
func seedGlobexManifest(t *testing.T, w *isolationWorld) {
	t.Helper()
	globex := orgOf(t, w.carol)
	today := time.Now().UTC().Format(time.DateOnly)
	if code, out, err := stack.PaddockServer(testContext(t, 2*time.Minute), "audit", "seal", "--day", today, "--org", globex.String()); err != nil || code != 0 {
		t.Fatalf("audit seal for globex: exit %d, %v\n%s", code, err, out)
	}
}

// isolationVerifyDay is a day long before any audit data: its verification fails with "no manifest" whatever the
// stack holds, and leaves no trace on the chain itself.
const isolationVerifyDay = "2000-01-01"

// seedGlobexVerificationRun records a failed verification run of globex with `paddock-server audit verify` (plan
// M8b decision 28) and adds its ID to the globex IDs.
func seedGlobexVerificationRun(t *testing.T, w *isolationWorld) {
	t.Helper()
	globex := orgOf(t, w.carol)
	_, out, err := stack.PaddockServer(testContext(t, 2*time.Minute), "audit", "verify", "--org", globex.String(),
		"--from", isolationVerifyDay, "--to", isolationVerifyDay)
	if err != nil {
		t.Fatalf("audit verify for globex: %v\n%s", err, out)
	}
	// printedRun of audit_integrity_test.go is not visible here: this file is also built without the tests.
	for _, line := range strings.Split(out, "\n") {
		if id, ok := strings.CutPrefix(strings.TrimSpace(line), "run "); ok {
			w.globexIDs = append(w.globexIDs, id)
			return
		}
	}
	t.Fatalf("audit verify for globex printed no run ID:\n%s", out)
}

// listIsolationDynamicQueries are list searches whose values are globex IDs known only at run time (plan M7c
// decision 31: the audit log's target_id); the gate runs them like listIsolationQueries.
var listIsolationDynamicQueries = map[string][]func(w *isolationWorld) url.Values{
	// PDK-716: globex's group id as the device_group_id filter finds globex's device as carol and nothing of globex as alice.
	"/api/v1/software-catalog/{id}/devices": {
		func(w *isolationWorld) url.Values { return url.Values{"device_group_id": {w.globexDeviceGroup}} },
	},
	"/api/v1/software-catalog": {
		func(w *isolationWorld) url.Values { return url.Values{"source_id": {w.globexSource}} },
	},
	"/api/v1/software-requests": {
		func(w *isolationWorld) url.Values { return url.Values{"device_id": {w.globexRequestDevice}} },
	},
	"/api/v1/devices/{id}/logins": {
		func(w *isolationWorld) url.Values { return url.Values{"username": {strings.ToLower(w.globexLogin)}} },
	},
	"/api/v1/devices/{id}/bundles": {
		func(w *isolationWorld) url.Values {
			return url.Values{"q": {strconv.FormatInt(w.globexBundleVersion, 10)}}
		},
	},
	"/api/v1/attention/devices": {
		func(w *isolationWorld) url.Values { return url.Values{"device_id": {w.globexDevice}} },
	},
	"/api/v1/compliance/snapshots": {
		func(w *isolationWorld) url.Values {
			return url.Values{"q": {w.globexSnapshotHash}, "page_size": {"100"}}
		},
	},
	"/api/v1/audit-events": {
		// Successes only: acme's own failed attempts on the globex device (the item checks above) are acme events that
		// carry the ID alice sent.
		func(w *isolationWorld) url.Values {
			return url.Values{"target_id": {w.globexDevice}, "outcome": {"success"}, "page_size": {"100"}}
		},
	},
}

// currentMCPPolicy reads the MCP policy at path as an McpSettingsInput, so that writing it back changes nothing.
func currentMCPPolicy(t *testing.T, p *env.Portal, path string) map[string]any {
	t.Helper()
	res := call(t, p, http.MethodGet, path, nil)
	expectStatus(t, res, http.StatusOK, "")
	var cur map[string]any
	if err := res.JSON(&cur); err != nil {
		t.Fatal(err)
	}
	return map[string]any{"enabled": cur["enabled"], "write_enabled": cur["write_enabled"], "mode": cur["mode"],
		"allowed_operations": cur["allowed_operations"]}
}

// seedGlobexChangeRequest stores an open change request of globex as a requester would leave it (four-eyes approval,
// plan M21 decision 27) and returns its ID; the change request endpoints need data of their own to make the isolation
// checks non-vacuous. Nobody approves it, and it expires after 7 days.
func seedGlobexChangeRequest(t *testing.T, device string) string {
	t.Helper()
	dsn, err := stack.PaddockOwnerDSN()
	if err != nil {
		t.Fatal(err)
	}
	ctx := testContext(t, time.Minute)
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.Background()) }()
	id := uuid.Must(uuid.NewV7())
	if _, err := conn.Exec(ctx, `INSERT INTO change_request (id, organization_id, operation, path_params, body, reason, state,
		requested_by, requested_by_name, expires_at)
		SELECT $2, organization_id, 'updatePermissionProfile', jsonb_build_object('id', $3::text), '{"class":"full"}',
		  'globex-iso change', 'requested', $4, 'globex-iso requester', now() + interval '7 days'
		FROM device WHERE id = $1`, device, id, uuid.NewString(), uuid.Must(uuid.NewV7())); err != nil {
		t.Fatal(err)
	}
	return id.String()
}

// seedGlobexBaseline switches globex's baseline on and stores one failing result for its device, as the worker would
// from Fleet; the lists of the baseline need data of their own to make the isolation checks non-vacuous.
func seedGlobexBaseline(t *testing.T, device string) {
	t.Helper()
	dsn, err := stack.PaddockOwnerDSN()
	if err != nil {
		t.Fatal(err)
	}
	ctx := testContext(t, time.Minute)
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.Background()) }()
	if _, err := conn.Exec(ctx, `INSERT INTO organization_baseline (organization_id, enabled)
		SELECT organization_id, true FROM device WHERE id = $1 ON CONFLICT (organization_id) DO UPDATE SET enabled = true`, device); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, `INSERT INTO inventory_policy_result (device_id, organization_id, policy_key, passing, updated_at, failing_since)
		SELECT id, organization_id, $2, false, now(), now() - interval '1 hour' FROM device WHERE id = $1
		ON CONFLICT (device_id, policy_key) DO NOTHING`, device, isolationBaselineKey); err != nil {
		t.Fatal(err)
	}
}
