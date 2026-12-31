package acceptance

import (
	"context"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/phischl/paddock-mdm/pkg/protocol"
	"github.com/phischl/paddock-mdm/test/acceptance/internal/env"
)

// attentionDetails returns the detail of each attention row of the query, keyed by kind.
func attentionDetails(t *testing.T, p *env.Portal, q url.Values) map[string]string {
	t.Helper()
	res := call(t, p, http.MethodGet, "/api/v1/attention?"+q.Encode(), nil)
	expectStatus(t, res, http.StatusOK, "")
	var page struct {
		Items []struct {
			Kind   string `json:"kind"`
			Detail string `json:"detail"`
		} `json:"items"`
	}
	if err := res.JSON(&page); err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, it := range page.Items {
		out[it.Kind] = it.Detail
	}
	return out
}

// TestAttentionTriggerFailed (PDK-1184c, plan M22 decision 78, gate F-11-3): a device whose apply report names a
// resource failed by its change trigger is listed as trigger_failed with the number of such resources as detail, for
// the organization's administrator and auditor; a failure of another kind is not counted, another organization never
// sees it, and the device leaves the list once the device reports the resource drift-corrected.
func TestAttentionTriggerFailed(t *testing.T) {
	alice := login(t, env.Alice)
	suffix := uniqueSuffix()
	d := activeDevice(t, alice, namedGroup(t, alice, "trigger failed"), "att-trg-"+suffix)
	hostname := getDevice(t, alice, d.DeviceID).Hostname
	triggerID, otherID := "file:/etc/paddock-gates/trg-"+suffix+".conf", "unit:trg-other-"+suffix+".service"
	message := "trigger_failed: restart_unit:trg-" + suffix + ".service: exit status 1"

	version := waitBundleVersion(t, alice, d.DeviceID)
	sendBundleEvent(t, d, 1, protocol.EventBundleApplied, map[string]any{
		"version": version, "changed": 1, "mode": "enforce",
		"errors": []map[string]string{{"id": triggerID, "message": message}, {"id": otherID, "message": "unit not found"}},
		"resources": []map[string]any{
			{"id": triggerID, "status": "failed", "message": message}, {"id": otherID, "status": "failed", "message": "unit not found"},
		},
	})
	q := url.Values{"q": {hostname}, "kind": {"trigger_failed"}, "page_size": {"10"}}
	eventually(t, "trigger_failed listed for "+hostname, time.Minute, func() bool {
		return attentionDetails(t, alice, q)["trigger_failed"] == "1"
	})
	if got := attentionDetails(t, login(t, env.Bob), q); got["trigger_failed"] != "1" {
		t.Fatalf("org_auditor: attention of %s %v, want trigger_failed with detail 1", hostname, got)
	}
	if n := listCount(t, login(t, env.Carol), "/api/v1/attention", q); n != 0 {
		t.Fatalf("carol sees trigger_failed of the acme device %s", hostname)
	}

	sendBundleEvent(t, d, 2, protocol.EventConfigDriftCorrected, map[string]any{"version": version, "resource_ids": []string{triggerID}})
	eventually(t, "trigger_failed gone for "+hostname, time.Minute, func() bool {
		return listCount(t, alice, "/api/v1/attention", q) == 0
	})
}

// TestAttentionSecretsCarried (PDK-1184c, plan M22 decisions 85 and 91): a device with two secrets_carried compile
// warnings is listed once as secrets_carried with detail 2 for the organization's administrator and auditor; another
// organization never sees it, and the row is gone once the warnings are.
func TestAttentionSecretsCarried(t *testing.T) {
	alice := login(t, env.Alice)
	d := activeDevice(t, alice, namedGroup(t, alice, "secrets carried"), "att-sec-"+uniqueSuffix())
	ctx := testContext(t, time.Minute)
	if _, _, err := d.Checkin(ctx); err != nil {
		t.Fatal(err)
	}
	hostname := getDevice(t, alice, d.DeviceID).Hostname
	db := ownerDB(t)
	if _, err := db.Exec(ctx, `INSERT INTO compile_warning (organization_id, device_id, code, params)
		SELECT organization_id, id, 'secrets_carried', jsonb_build_object('resource_id', 'network:' || n)
		FROM device, generate_series(1, 2) n WHERE id = $1`, d.DeviceID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = db.Exec(context.Background(), "DELETE FROM compile_warning WHERE device_id = $1 AND code = 'secrets_carried'", d.DeviceID)
	})
	q := url.Values{"q": {hostname}, "kind": {"secrets_carried"}, "page_size": {"10"}}
	for role, p := range map[string]*env.Portal{"org_admin": alice, "org_auditor": login(t, env.Bob)} {
		if got := attentionDetails(t, p, q); len(got) != 1 || got["secrets_carried"] != "2" {
			t.Fatalf("%s: attention of %s %v, want secrets_carried with detail 2", role, hostname, got)
		}
	}
	if n := listCount(t, login(t, env.Carol), "/api/v1/attention", q); n != 0 {
		t.Fatalf("carol sees secrets_carried of the acme device %s", hostname)
	}

	if _, err := db.Exec(ctx, "DELETE FROM compile_warning WHERE device_id = $1 AND code = 'secrets_carried'", d.DeviceID); err != nil {
		t.Fatal(err)
	}
	if n := listCount(t, alice, "/api/v1/attention", q); n != 0 {
		t.Fatalf("secrets_carried rows for %s after the warnings are gone: %d", hostname, n)
	}
}
