package app_test

import (
	"context"
	"fmt"
	"sort"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/phischl/paddock-mdm/server/internal/testsupport/pgtest"
)

// attentionRow is one row of attention_condition as the test compares it.
type attentionRow struct {
	Kind, Device, Detail, ID, State, OSRelease string
	Since                                      time.Time
	LastContact                                *time.Time
}

func (r attentionRow) String() string {
	lc := "NULL"
	if r.LastContact != nil {
		lc = r.LastContact.UTC().Format(time.RFC3339Nano)
	}
	return fmt.Sprintf("%s %s since=%s detail=%q id=%s state=%s os=%s last_contact=%s", r.Kind, r.Device,
		r.Since.UTC().Format(time.RFC3339Nano), r.Detail, r.ID, r.State, r.OSRelease, lc)
}

// readAttention runs the view as paddock_api in org (a savepoint, so the role and the context end with it).
func readAttention(ctx context.Context, t *testing.T, tx pgx.Tx, org uuid.UUID, from string) ([]attentionRow, error) {
	t.Helper()
	sp, err := tx.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sp.Rollback(ctx) }()
	if _, err := sp.Exec(ctx, "SET LOCAL ROLE paddock_api"); err != nil {
		t.Fatal(err)
	}
	if org != uuid.Nil {
		if _, err := sp.Exec(ctx, "SELECT set_config('paddock.org_id', $1, true)", org.String()); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := sp.Query(ctx, "SELECT kind, device_id::text, since, detail, id, device_state, os_release::text, last_contact_at FROM "+from+" ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []attentionRow
	for rows.Next() {
		var r attentionRow
		var os *string
		if err := rows.Scan(&r.Kind, &r.Device, &r.Since, &r.Detail, &r.ID, &r.State, &os, &r.LastContact); err != nil {
			return nil, err
		}
		if os != nil {
			r.OSRelease = *os
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// TestAttentionFunctionMatchesBranches (PDK-1283, ADR 0055 amendment 2026-12-09 (8) decision 26 and amendment
// 2026-12-10 (8b) decision 32): the view attention_condition, computed by paddock_attention_conditions(), returns
// exactly the rows the branches define, one device per kind and the edge cases of the rewritten branches (a
// revocation request of a retired device, the newest of two disk conversions, the newest of two bundles), each with
// the device's state, os_release and last contact. A device without a status row has no last contact. Everything runs
// in one transaction that is rolled back.
func TestAttentionFunctionMatchesBranches(t *testing.T) {
	env := pgtest.SharedPaddock(t)
	ctx := context.Background()
	super, err := pgx.Connect(ctx, env.Super)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = super.Close(ctx) })
	tx, err := super.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	base := time.Now().UTC().Truncate(time.Microsecond)
	ago := func(d time.Duration) time.Time { return base.Add(-d) }
	const hour = time.Hour
	const day = 24 * time.Hour

	org := uuid.Must(uuid.NewV7())
	exec("INSERT INTO organization (id, slug, name, status) VALUES ($1, $2, 'O', 'active')", org, "o"+org.String()[24:])
	exec("INSERT INTO agent_release (version, status, created_by, published_at) VALUES ('500.0.0', 'published', 't', now()) ON CONFLICT (version) DO UPDATE SET status = 'published'")
	exec(`INSERT INTO agent_rollout (version, status, started_by, updated_at) VALUES ('500.0.0', 'completed', 't', '2300-01-01T00:00:00Z')
		ON CONFLICT (version) DO UPDATE SET status = 'completed', updated_at = EXCLUDED.updated_at`)

	type deviceInfo struct {
		state, os string
		contact   *time.Time
	}
	devices := map[uuid.UUID]deviceInfo{}
	// device inserts an organization device; contact, when set, gives it a status row with that last contact.
	device := func(host, state string, contact *time.Time) uuid.UUID {
		t.Helper()
		id := uuid.Must(uuid.NewV7())
		os := fmt.Sprintf(`{"name": "%s"}`, host)
		exec("INSERT INTO device (id, organization_id, hostname, state, state_changed_at, enrollment_method, os_release) VALUES ($1, $2, $3, $4, $5, 'unknown', $6::jsonb)",
			id, org, host, state, ago(48*hour), os)
		if contact != nil {
			exec("INSERT INTO device_status (device_id, organization_id, last_contact_at) VALUES ($1, $2, $3)", id, org, *contact)
		}
		devices[id] = deviceInfo{state, os, contact}
		return id
	}
	contact := ago(30 * time.Minute)
	withContact := func(host string) uuid.UUID { return device(host, "active", &contact) }
	var want []attentionRow
	expect := func(kind string, dev uuid.UUID, since time.Time, detail, id string) {
		info := devices[dev]
		want = append(want, attentionRow{Kind: kind, Device: dev.String(), Since: since, Detail: detail, ID: id,
			State: info.state, OSRelease: info.os, LastContact: info.contact})
	}

	alertDev := device("alert", "active", nil)
	alertID := uuid.Must(uuid.NewV7())
	exec("INSERT INTO device_alert (id, organization_id, device_id, kind, raised_at) VALUES ($1, $2, $3, 'stale_warning', $4)", alertID, org, alertDev, ago(3*hour))
	expect("stale_warning", alertDev, ago(3*hour), "", "stale_warning:"+alertID.String())

	lost := withContact("lost")
	exec("UPDATE device_status SET presumed_lost_at = $2 WHERE device_id = $1", lost, ago(2*hour))
	expect("presumed_lost", lost, ago(2*hour), "", "presumed_lost:"+lost.String())

	quarantined := device("quarantined", "quarantined", nil)
	expect("quarantined", quarantined, ago(48*hour), "", "quarantined:"+quarantined.String())

	disk := withContact("disk")
	exec(`UPDATE device_status SET health = '{"disk": {"state": "degraded"}}' WHERE device_id = $1`, disk)
	expect("disk_not_compliant", disk, contact, "degraded", "disk_not_compliant:"+disk.String())
	diskOK := withContact("disk-ok")
	exec(`UPDATE device_status SET health = '{"disk": {"state": "compliant"}}' WHERE device_id = $1`, diskOK)

	outdated := withContact("outdated")
	exec("UPDATE device_status SET agent_version = '499.0.0' WHERE device_id = $1", outdated)
	expect("agent_outdated", outdated, contact, "499.0.0", "agent_outdated:"+outdated.String())

	login := withContact("login")
	exec(`UPDATE device_status SET login_state = $2::jsonb WHERE device_id = $1`, login,
		fmt.Sprintf(`{"login": {"type": "login.apply_failed", "occurred_at": %q, "params": {"stage": "pam"}}}`, ago(hour).Format(time.RFC3339Nano)))
	expect("login_apply_failed", login, ago(hour), "pam", "login_apply_failed:"+login.String())
	sudo := withContact("sudo")
	exec(`UPDATE device_status SET login_state = '{"sudo": {"type": "sudo.apply_failed"}}' WHERE device_id = $1`, sudo)
	expect("sudo_apply_failed", sudo, ago(48*hour), "", "sudo_apply_failed:"+sudo.String())

	revoked := device("revoked", "active", nil)
	pendingID := uuid.Must(uuid.NewV7())
	exec("INSERT INTO revocation_request (id, organization_id, device_id, action, status, requested_by, requested_at) VALUES ($1, $2, $3, 'lock', 'requested', $4, $5)",
		pendingID, org, revoked, uuid.Must(uuid.NewV7()), ago(5*hour))
	expect("revocation_pending", revoked, ago(5*hour), "lock:requested", "revocation:"+pendingID.String())
	retired := device("retired", "retired", nil)
	expiredID := uuid.Must(uuid.NewV7())
	exec("INSERT INTO revocation_request (id, organization_id, device_id, action, status, requested_by, requested_at, finished_at) VALUES ($1, $2, $3, 'destroy', 'expired', $4, $5, $6)",
		expiredID, org, retired, uuid.Must(uuid.NewV7()), ago(2*day), ago(day))
	expect("revocation_expired", retired, ago(day), "destroy:expired", "revocation:"+expiredID.String())

	rollback := withContact("rollback")
	exec("UPDATE device_status SET agent_version = '501.0.0' WHERE device_id = $1", rollback)
	exec("INSERT INTO agent_update_report (device_id, organization_id, version, outcome, reported_at) VALUES ($1, $2, '501.0.0', 'rollback_failed', $3)", rollback, org, ago(6*hour))
	expect("agent_rollback_pending", rollback, ago(6*hour), "501.0.0", "agent_rollback_pending:"+rollback.String())

	policy := func(dev uuid.UUID, key string, passing bool, alerted *time.Time, failingSince *time.Time) {
		t.Helper()
		exec("INSERT INTO inventory_policy_result (device_id, organization_id, policy_key, passing, updated_at, alerted_at, failing_since) VALUES ($1, $2, $3, $4, now(), $5, $6)",
			dev, org, key, passing, alerted, failingSince)
	}
	notRunning := device("not-running", "active", nil)
	policy(notRunning, "paddock_agent_running", false, timePtr(ago(7*hour)), nil)
	expect("agent_not_running", notRunning, ago(7*hour), "", "agent_not_running:"+notRunning.String())
	binary := device("binary", "active", nil)
	policy(binary, "paddock_agent_binary_known", false, timePtr(ago(8*hour)), nil)
	expect("agent_binary_changed", binary, ago(8*hour), "", "agent_binary_changed:"+binary.String())
	baseline := device("baseline", "active", nil)
	policy(baseline, "bl_a", false, nil, timePtr(ago(30*hour)))
	policy(baseline, "bl_b", false, nil, timePtr(ago(26*hour)))
	policy(baseline, "bl_fresh", false, nil, timePtr(ago(hour)))
	policy(baseline, "bl_ok", true, nil, nil)
	expect("baseline_failed", baseline, ago(6*hour), "2", "baseline_failed:"+baseline.String())

	uninstall := device("uninstall", "active", nil)
	commandID := uuid.Must(uuid.NewV7())
	exec("INSERT INTO device_command (id, organization_id, device_id, type, status, expires_at) VALUES ($1, $2, $3, 'uninstall', 'pending', now() + interval '1 day')", commandID, org, uninstall)
	exec("UPDATE device SET uninstall_requested_at = $2, uninstall_mode = 'leave', uninstall_command_id = $3 WHERE id = $1", uninstall, ago(9*hour), commandID)
	expect("uninstall_pending", uninstall, ago(9*hour), "leave:pending", "uninstall_pending:"+uninstall.String())

	bundle := func(dev uuid.UUID, version int, created time.Time) {
		t.Helper()
		exec("INSERT INTO bundle (device_id, version, organization_id, content_sha256, envelope_sha256, object_key, schema_version, created_at) VALUES ($1, $2, $3, sha256($4::bytea), sha256($4::bytea), 'k', 2, $5)",
			dev, version, org, []byte(dev.String()), created)
	}
	behind := withContact("behind")
	exec("UPDATE device_status SET applied_bundle_version = 1 WHERE device_id = $1", behind)
	bundle(behind, 1, ago(5*hour))
	bundle(behind, 2, ago(3*hour))
	expect("config_behind", behind, ago(3*hour), "1 < 2", "config_behind:"+behind.String())
	current := withContact("current")
	exec("UPDATE device_status SET applied_bundle_version = 2 WHERE device_id = $1", current)
	bundle(current, 1, ago(5*hour))
	bundle(current, 2, ago(3*hour))

	conversion := func(dev uuid.UUID, phase string, at time.Time) uuid.UUID {
		t.Helper()
		id, command := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
		exec("INSERT INTO device_command (id, organization_id, device_id, type, status, expires_at) VALUES ($1, $2, $3, 'disk_convert', 'succeeded', now() + interval '1 day')", command, org, dev)
		exec(`INSERT INTO device_disk_conversion (id, organization_id, device_id, command_id, reason, phase, phase_at, failure_stage, failure_reason)
			VALUES ($1, $2, $3, $4, 'r', $5, $6, 'stage', 'why')`, id, org, dev, command, phase, at)
		return id
	}
	newestFailed := device("conv-newest-failed", "active", nil)
	conversion(newestFailed, "completed", ago(10*hour))
	failedID := conversion(newestFailed, "failed", ago(9*hour))
	expect("disk_conversion_failed", newestFailed, ago(9*hour), "stage:why", "disk_conversion_failed:"+failedID.String())
	olderFailed := device("conv-older-failed", "active", nil)
	conversion(olderFailed, "failed", ago(12*hour))
	conversion(olderFailed, "completed", ago(11*hour))
	retry := device("conv-retry", "active", nil)
	conversion(retry, "failed", ago(12*hour))
	conversion(retry, "encrypting", ago(11*hour))

	drift := withContact("drift")
	exec("UPDATE device_status SET clock_drift_since = $2, clock_offset_s = 120 WHERE device_id = $1", drift, ago(11*hour))
	expect("clock_drift", drift, ago(11*hour), "120 s", "clock_drift:"+drift.String())

	gap := device("gap", "active", nil)
	gapID := uuid.Must(uuid.NewV7())
	exec("INSERT INTO device_event_gap (id, organization_id, device_id, from_seq, to_seq, first_seen_at, first_seen_last_seq, reported_at) VALUES ($1, $2, $3, 3, 5, $4, 9, $4)", gapID, org, gap, ago(12*hour))
	expect("event_gap", gap, ago(12*hour), "3-5", "event_gap:"+gapID.String())

	reportOnly := device("report-only", "active", nil)
	exec("UPDATE device SET config_mode = 'report_only', config_mode_changed_at = $2, enrollment_method = 'adopted' WHERE id = $1", reportOnly, ago(13*hour))
	expect("report_only", reportOnly, ago(13*hour), "adopted", "report_only:"+reportOnly.String())

	requests := device("requests", "active", nil)
	entryID := uuid.Must(uuid.NewV7())
	exec("INSERT INTO software_catalog_entry (id, organization_id, name, packages) VALUES ($1, $2, 'e', '[]')", entryID, org)
	for i, at := range []time.Time{ago(14 * hour), ago(15 * hour)} {
		exec(`INSERT INTO software_request (id, organization_id, catalog_entry_id, device_id, username, state, requested_at, expires_at, approval_epoch)
			VALUES ($1, $2, $3, $4, $6, 'requested', $5, now() + interval '1 day', 1)`, uuid.Must(uuid.NewV7()), org, entryID, requests, at, fmt.Sprint("u", i))
	}
	expect("software_requests_open", requests, ago(15*hour), "2", "software_requests_open:"+requests.String())

	patch := device("patch", "active", nil)
	exec(`INSERT INTO vulnerability_finding (device_id, organization_id, cve, software_name, software_version, cvss_score, severity, fixed_version, first_seen_at)
		VALUES ($1, $2, 'CVE-2000-0001', 'p', '1', 9.8, 'critical', '2', $3)`, patch, org, ago(20*day))
	expect("patch_sla_breached", patch, ago(20*day).Add(8*day), "1", "patch_sla_breached:"+patch.String())

	reboot := withContact("reboot")
	exec("UPDATE device_status SET reboot_pending_since = $2 WHERE device_id = $1", reboot, ago(10*day+hour))
	expect("reboot_overdue", reboot, ago(10*day+hour).Add(7*day), "10", "reboot_overdue:"+reboot.String())

	silent := device("silent", "active", nil)
	exec("INSERT INTO device_inventory_ref (device_id, organization_id, external_id, fleet_silent_reported_at) VALUES ($1, $2, 'x', $3)", silent, org, ago(16*hour))
	expect("fleetd_silent", silent, ago(16*hour), "", "fleetd_silent:"+silent.String())

	vpnDown := withContact("vpn-down")
	exec(`UPDATE device_status SET network_state = jsonb_build_object(
		'p1', jsonb_build_object('type', 'network.profile_disabled', 'occurred_at', $2::timestamptz, 'params', '{}'::jsonb),
		'p2', jsonb_build_object('type', 'network.profile_disabled', 'occurred_at', $3::timestamptz, 'params', '{}'::jsonb),
		'p3', jsonb_build_object('type', 'network.profile_enabled', 'occurred_at', $2::timestamptz, 'params', '{}'::jsonb))
		WHERE device_id = $1`, vpnDown, ago(16*hour), ago(17*hour))
	expect("network_profile_disabled", vpnDown, ago(17*hour), "2", "network_profile_disabled:"+vpnDown.String())
	vpnUp := withContact("vpn-up")
	exec(`UPDATE device_status SET network_state = jsonb_build_object(
		'p1', jsonb_build_object('type', 'network.profile_enabled', 'occurred_at', $2::timestamptz, 'params', '{}'::jsonb))
		WHERE device_id = $1`, vpnUp, ago(17*hour))

	sort.Slice(want, func(i, j int) bool { return want[i].ID < want[j].ID })
	got, err := readAttention(ctx, t, tx, org, "attention_condition")
	if err != nil {
		t.Fatal(err)
	}
	compareAttention(t, "attention_condition", got, want)
}

func timePtr(v time.Time) *time.Time { return &v }

func compareAttention(t *testing.T, name string, got, want []attentionRow) {
	t.Helper()
	if len(got) != len(want) {
		t.Errorf("%s: %d rows, want %d", name, len(got), len(want))
	}
	index := map[string]attentionRow{}
	for _, g := range got {
		index[g.ID] = g
	}
	for _, w := range want {
		g, ok := index[w.ID]
		switch {
		case !ok:
			t.Errorf("%s: missing row %s", name, w)
		case g.Kind != w.Kind || g.Device != w.Device || g.Detail != w.Detail || g.State != w.State || g.OSRelease != w.OSRelease ||
			!g.Since.Equal(w.Since) || (g.LastContact == nil) != (w.LastContact == nil) ||
			(g.LastContact != nil && !g.LastContact.Equal(*w.LastContact)):
			t.Errorf("%s:\n got  %s\n want %s", name, g, w)
		}
		delete(index, w.ID)
	}
	for _, g := range index {
		t.Errorf("%s: unexpected row %s", name, g)
	}
}

// TestAttentionFunctionIsolation (PDK-1283, ADR 0055 amendment 2026-12-09 (8), conditions 1 and 2): the function and
// the view run with the caller's rights, so each returns only the rows of the organization in the transaction's
// context, and without that context both fail instead of returning rows.
func TestAttentionFunctionIsolation(t *testing.T) {
	env := pgtest.SharedPaddock(t)
	ctx := context.Background()
	super, err := pgx.Connect(ctx, env.Super)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = super.Close(ctx) })
	tx, err := super.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	orgs := [2]uuid.UUID{uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())}
	var quarantined [2]uuid.UUID
	var osRelease [2]string
	var contact [2]time.Time
	base := time.Now().UTC().Truncate(time.Microsecond)
	for i, org := range orgs {
		if _, err := tx.Exec(ctx, "INSERT INTO organization (id, slug, name, status) VALUES ($1, $2, 'O', 'active')", org, "o"+org.String()[24:]); err != nil {
			t.Fatal(err)
		}
		quarantined[i] = uuid.Must(uuid.NewV7())
		osRelease[i] = fmt.Sprintf(`{"org": "%d"}`, i)
		contact[i] = base.Add(time.Duration(i) * time.Hour)
		if _, err := tx.Exec(ctx, "INSERT INTO device (id, organization_id, hostname, state, os_release) VALUES ($1, $2, 'q', 'quarantined', $3::jsonb)", quarantined[i], org, osRelease[i]); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, "INSERT INTO device_status (device_id, organization_id, last_contact_at) VALUES ($1, $2, $3)", quarantined[i], org, contact[i]); err != nil {
			t.Fatal(err)
		}
	}
	for i, org := range orgs {
		for _, from := range []string{"attention_condition", "paddock_attention_conditions()"} {
			got, err := readAttention(ctx, t, tx, org, from)
			if err != nil {
				t.Fatalf("%s in organization %d: %v", from, i, err)
			}
			if len(got) != 1 || got[0].Device != quarantined[i].String() {
				t.Errorf("%s in organization %d returned %v, want only the device %s", from, i, got, quarantined[i])
				continue
			}
			if got[0].State != "quarantined" || got[0].OSRelease != osRelease[i] || got[0].LastContact == nil || !got[0].LastContact.Equal(contact[i]) {
				t.Errorf("%s in organization %d returned %s, want state quarantined, os_release %s, last contact %s", from, i, got[0], osRelease[i], contact[i])
			}
		}
	}
	for _, from := range []string{"attention_condition", "paddock_attention_conditions()"} {
		if got, err := readAttention(ctx, t, tx, uuid.Nil, from); err == nil {
			t.Errorf("%s without organization context returned %d rows, want an error", from, len(got))
		}
	}
}
