package admin

import (
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/phischl/paddock-mdm/server/internal/transport/http/admin/listing"
)

// lists maps the operationId of every collection GET to its list definition and its static list query.
var lists = map[string]struct {
	spec       listing.Spec
	queryFile  string // relative to server/internal/adapters
	queryName  string
	tieBreaker string
}{
	"listDeviceGroups":          {deviceGroupList, "postgres/queries/device_group.sql", "ListDeviceGroups", "id"},
	"listAuditEvents":           {auditEventList, "auditpg/queries/audit.sql", "ListAuditEvents", "event_id"},
	"listAuditVerificationRuns": {auditVerificationRunList, "auditpg/queries/audit.sql", "ListAuditVerificationRuns", "id"},
	"listComplianceSnapshots":   {complianceSnapshotList, "postgres/queries/compliance.sql", "ListComplianceSnapshots", "day"},
	"listAuditManifests":        {auditManifestList, "auditpg/queries/audit.sql", "ListAuditManifestsWithVerification", "day"},
	"listAuditExports":          {auditExportList, "auditpg/queries/export.sql", "ListAuditExports", "id"},
	"listOrganizations":         {organizationList, "postgres/queries/organization.sql", "ListOrganizations", "id"},

	"listEnrollmentTokens":   {enrollmentTokenList, "postgres/queries/enrollment_token.sql", "ListEnrollmentTokens", "id"},
	"listApiTokens":          {apiTokenList, "postgres/queries/api_token.sql", "ListApiTokens", "id"},
	"listUserOffboardings":   {userOffboardingList, "postgres/queries/user_offboarding.sql", "ListUserOffboardings", "id"},
	"listChangeSets":         {changeSetList, "postgres/queries/change_set.sql", "ListChangeSets", "id"},
	"listDevices":            {deviceList, "postgres/queries/device.sql", "ListDevices", `device\.id`},
	"listDeviceGroupDevices": {deviceList, "postgres/queries/device.sql", "ListDevices", `device\.id`},
	"listDeviceCommands":     {deviceCommandList, "postgres/queries/command.sql", "ListDeviceCommands", "id"},
	"listDeviceHandovers":    {deviceHandoverList, "postgres/queries/handover.sql", "ListDeviceHandovers", "id"},
	"listDeviceDiagnostics":  {deviceDiagnosticsList, "postgres/queries/diagnostics.sql", "ListDeviceDiagnostics", `dd\.id`},
	"listDiagnostics":        {diagnosticsList, "postgres/queries/diagnostics.sql", "ListAllDeviceDiagnostics", `dd\.id`},
	"listManagedFiles":       {managedFileList, "postgres/queries/managed_config.sql", "ListManagedFiles", "id"},
	"listManagedUnits":       {managedUnitList, "postgres/queries/managed_config.sql", "ListManagedUnits", "id"},
	"listAttention":          {attentionList, "postgres/queries/attention.sql", "ListAttention", "id"},
	"listAttentionDevices":   {attentionDeviceList, "postgres/queries/attention.sql", "ListAttentionDevices", "hostname, device_id"},
	"listFindings":           {findingRecordList, "postgres/queries/findings.sql", "ListFindings", `f\.id`},
	"listAccounts":           {accountList, "postgres/queries/accounts.sql", "ListOrgAccounts", "id"},
	"listNotificationDestinations": {notificationDestinationList, "postgres/queries/notifications.sql",
		"ListNotificationDestinations", `d\.id`},
	"listPlatformNotificationDestinations": {notificationDestinationList, "postgres/queries/notifications.sql",
		"ListNotificationDestinations", `d\.id`},
	"listCompileWarnings":       {compileWarningList, "postgres/queries/compile_warning.sql", "ListCompileWarnings", `w\.id`},
	"listConfigSecrets":         {configSecretList, "postgres/queries/config_secret.sql", "ListConfigSecrets", "id"},
	"listNetworkCACertificates": {networkCAList, "postgres/queries/network.sql", "ListNetworkCACertificates", "id"},
	"listNetworkWiFiProfiles":   {networkWiFiList, "postgres/queries/network.sql", "ListNetworkWiFiProfiles", "id"},
	"listNetworkWireGuardProfiles": {networkWireGuardList, "postgres/queries/network.sql", "ListNetworkWireGuardProfiles",
		"id"},
	"listNetworkWireGuardPeers": {networkPeerList, "postgres/queries/network.sql", "ListWireGuardPeers",
		`v\.device_id`},
	"listPackageHolds":     {packageHoldList, "postgres/queries/updates.sql", "ListPackageHolds", "id"},
	"listSoftwareSources":  {softwareSourceList, "postgres/queries/software.sql", "ListSoftwareSources", "id"},
	"listSoftwarePackages": {softwarePackageList, "postgres/queries/software_repository.sql", "ListSoftwarePackages", "id"},
	"listSoftwareCatalog":  {softwareCatalogList, "postgres/queries/software.sql", "ListSoftwareCatalogEntries", `e\.id`},
	"listSoftwareRequests": {softwareRequestList, "postgres/queries/software_request.sql", "ListSoftwareRequests", "id"},
	"listSoftwareAssignments": {softwareAssignmentList, "postgres/queries/software.sql", "ListSoftwareAssignments",
		`a\.id`},

	"listDeviceConfigStatus": {deviceResourceStatusList, "postgres/queries/device_config_status.sql", "ListDeviceResourceStatus", "resource_id"},
	"listDeviceBundles":      {deviceBundleList, "postgres/queries/device_config_status.sql", "ListDeviceBundles", `b\.version`},
	"listConfigStatus":       {configStatusList, "postgres/queries/device_config_status.sql", "ListConfigStatus", "resource_id"},
	"listConfigRollouts":     {configRolloutList, "postgres/queries/config_rollout.sql", "ListConfigRollouts", `r\.id`},
	// Whether a device is in the wave depends on its bucket in the rollout, computed in Go: sorted in memory.
	"listConfigRolloutDevices": {configRolloutDeviceList, "", "", ""},
	// The derived software states are computed in Go too (ADR 0028): sorted in memory.
	"listDeviceManagedSoftware":  {deviceManagedSoftwareList, "", "", ""},
	"listSoftwareCatalogDevices": {softwareCatalogDeviceList, "", "", ""},

	"listAgentReleases":      {agentReleaseList, "postgres/queries/agent_release.sql", "ListAgentReleases", "version"},
	"listIpAllowlist":        {ipAllowlistList, "postgres/queries/ip_allowlist.sql", "ListIPAllowlistEntries", "id"},
	"listBackupTargets":      {backupTargetList, "postgres/queries/backup.sql", "ListBackupTargets", "id"},
	"listBackupRuns":         {backupRunList, "postgres/queries/backup.sql", "ListBackupRuns", "id"},
	"listBackupRestorePlans": {backupRestorePlanList, "postgres/queries/backup_restore.sql", "ListBackupRestorePlans", "id"},

	"listDeviceSoftware":        {deviceSoftwareList, "postgres/queries/inventory.sql", "ListDeviceSoftware", "name, version, source"},
	"listDeviceVulnerabilities": {findingList, "postgres/queries/inventory.sql", "ListDeviceVulnerabilities", "cve, software_name, software_version"},
	"listSoftware":              {softwareList, "postgres/queries/inventory.sql", "ListSoftware", "name, version"},
	"listVulnerabilities":       {vulnerabilityList, "postgres/queries/inventory.sql", "ListVulnerabilities", "cve"},
	"listVulnerabilityDevices":  {vulnerableDeviceList, "postgres/queries/inventory.sql", "ListVulnerabilityDevices", "device_id, software_name, software_version"},

	"listBaselineCheckDevices": {baselineDeviceList, "postgres/queries/baseline.sql", "ListBaselineCheckDevices", `d\.hostname, d\.id`},
	"listDeviceBaseline":       {deviceBaselineList, "postgres/queries/baseline.sql", "ListDeviceBaseline", `c\.key`},

	"listRevocationRequests": {revocationRequestList, "postgres/queries/revocation.sql", "ListRevocationRequests", `revocation_request\.id`},
	"listChangeRequests":     {changeRequestList, "postgres/queries/change_request.sql", "ListChangeRequests", "id"},

	"listUsers":              {userList, "postgres/queries/user.sql", "ListAppUsers", "id"},
	"listDeviceLogins":       {deviceLoginList, "postgres/queries/login_history.sql", "ListDeviceLoginEvents", "id"},
	"listUserDevices":        {ownedDeviceList, "postgres/queries/device.sql", "ListDevices", `device\.id`},
	"listUserSoftware":       {userSoftwareList, "postgres/queries/software.sql", "ListUserSoftware", `a\.id`},
	"listUserGroupMembers":   {userList, "postgres/queries/user.sql", "ListAppUsers", "id"},
	"listUserGroups":         {userGroupList, "postgres/queries/user.sql", "ListUserGroups", "id"},
	"listPermissionProfiles": {permissionProfileList, "postgres/queries/privilege.sql", "ListPermissionProfiles", "id"},
	"listProfileAssignments": {profileAssignmentList, "postgres/queries/privilege.sql", "ListProfileAssignments", "id"},
	// Authentik groups, listed from the identity provider and sorted in memory: no query.
	"listUpstreamGroups": {upstreamGroupList, "", "", ""},
	// The retained log of a deleted organization reads the same queries (ADR 0052 decision 7).
	"listDeletedOrganizationAuditEvents":  {auditEventList, "auditpg/queries/audit.sql", "ListAuditEvents", "event_id"},
	"listDeletedOrganizationAuditExports": {auditExportList, "auditpg/queries/export.sql", "ListAuditExports", "id"},
}

// sortColumns names the column a sort value orders by where it is not the column of that name: releases sort by
// their SemVer key (PDK-025).
var sortColumns = map[string]map[string]string{
	"listBaselineCheckDevices": {"hostname": "d.hostname", "failing_since": "r.failing_since"},
	"listDeviceBaseline":       {"key": "c.key", "severity": "c.severity_rank", "failing_since": "r.failing_since"},
	"listAgentReleases":        {"version": "version_key"},
	"listDeviceBundles":        {"version": "b.version", "created_at": "b.created_at"},
	"listNetworkWireGuardPeers": {"hostname": "v.hostname", "address": "v.address",
		"key_updated_at": "v.key_updated_at"},
	"listSoftwareCatalog": {
		"name": "e.name", "category": "e.category", "created_at": "e.created_at", "updated_at": "e.updated_at",
	},
	"listSoftwareAssignments": {"created_at": "a.created_at", "updated_at": "a.updated_at", "intent": "a.intent"},
	"listUserSoftware":        {"name": "e.name", "intent": "a.intent"},
	"listCompileWarnings":     {"created_at": "w.created_at", "hostname": "d.hostname", "code": "w.code"},
	"listDeviceDiagnostics":   {"requested_at": "dd.requested_at", "state": "dd.state"},
	"listDiagnostics":         {"requested_at": "dd.requested_at", "hostname": "d.hostname", "state": "dd.state"},
	"listFindings": {
		"last_seen_at": "f.last_seen_at", "opened_at": "f.opened_at", "status": "f.status", "hostname": "d.hostname",
		"code": "f.code",
	},
}

// TestListSpecsMatchContract keeps the handlers' list definitions equal to x-paddock-list and the sort enum of the
// contract (ADR 0018).
func TestListSpecsMatchContract(t *testing.T) {
	doc := loadSpec(t)
	seen := map[string]bool{}
	for path, item := range doc.Paths.Map() {
		op := item.Get
		if !isCollection(op) {
			continue
		}
		seen[op.OperationID] = true
		l, ok := lists[op.OperationID]
		if !ok {
			t.Errorf("collection GET %s (%s) has no list definition", path, op.OperationID)
			continue
		}
		ext, ok := op.Extensions["x-paddock-list"].(map[string]any)
		if !ok {
			t.Errorf("%s: missing x-paddock-list", path)
			continue
		}
		if got := strs(ext["sort"]); !slices.Equal(got, l.spec.Sort) {
			t.Errorf("%s: x-paddock-list.sort %v, handler %v", path, got, l.spec.Sort)
		}
		if ext["default_sort"] != l.spec.DefaultSort {
			t.Errorf("%s: x-paddock-list.default_sort %v, handler %s", path, ext["default_sort"], l.spec.DefaultSort)
		}
		var want []string
		for _, f := range l.spec.Sort {
			want = append(want, f, "-"+f)
		}
		param := op.Parameters.GetByInAndName("query", "sort")
		if param == nil {
			t.Errorf("%s: no sort parameter", path)
			continue
		}
		var enum []string
		for _, v := range param.Schema.Value.Enum {
			enum = append(enum, v.(string))
		}
		slices.Sort(want)
		slices.Sort(enum)
		if !slices.Equal(enum, want) {
			t.Errorf("%s: sort enum %v, want %v", path, enum, want)
		}
		if param.Schema.Value.Default != l.spec.DefaultSort {
			t.Errorf("%s: sort default %v, want %s", path, param.Schema.Value.Default, l.spec.DefaultSort)
		}
	}
	for id := range lists {
		if !seen[id] {
			t.Errorf("list definition %s has no collection GET in the contract", id)
		}
	}
}

// isCollection reports whether op is a collection GET: its 200 response is an object with an items array.
// reports are objects whose items are a fixed set of report lines, not a collection.
var reports = map[string]bool{
	"getUpgradeCheck": true, // the six items of the upgrade check (plan M16 §6.2)
}

func isCollection(op *openapi3.Operation) bool {
	if op == nil || reports[op.OperationID] {
		return false
	}
	ok := op.Responses.Status(http.StatusOK)
	if ok == nil || ok.Value == nil || ok.Value.Content.Get("application/json") == nil {
		return false
	}
	items := ok.Value.Content.Get("application/json").Schema.Value.Properties["items"]
	return items != nil && items.Value.Type.Is("array")
}

// TestListQueriesSortBranches checks decision 2 of plan M0.2: every allowed sort value has an ascending and a
// descending ORDER BY branch, and the primary key is the last sort key.
func TestListQueriesSortBranches(t *testing.T) {
	_, file, _, _ := runtime.Caller(0)
	adapters := filepath.Join(filepath.Dir(file), "..", "..", "..", "adapters")
	for id, l := range lists {
		if l.queryFile == "" {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(adapters, l.queryFile)) //nolint:gosec // fixed paths of the test table
		if err != nil {
			t.Fatal(err)
		}
		query := sqlQuery(string(raw), l.queryName)
		if query == "" {
			t.Errorf("%s: query %s not found in %s", id, l.queryName, l.queryFile)
			continue
		}
		for _, f := range l.spec.Sort {
			column := f
			if c, ok := sortColumns[id][f]; ok {
				column = c
			}
			for _, branch := range []string{
				"CASE WHEN @sort::text = '" + f + "' THEN " + column + " END ASC",
				"CASE WHEN @sort::text = '-" + f + "' THEN " + column + " END DESC",
			} {
				if !strings.Contains(query, branch) {
					t.Errorf("%s: %s lacks %q", id, l.queryName, branch)
				}
			}
		}
		if !regexp.MustCompile(`,\s*` + l.tieBreaker + `\s+LIMIT `).MatchString(query) {
			t.Errorf("%s: %s does not end its ORDER BY with the tie-breaker %s", id, l.queryName, l.tieBreaker)
		}
	}
}

// sqlQuery returns the text of the sqlc query name in a query file.
func sqlQuery(file, name string) string {
	_, rest, ok := strings.Cut(file, "-- name: "+name+" ")
	if !ok {
		return ""
	}
	query, _, _ := strings.Cut(rest, "-- name: ")
	return query
}

func strs(v any) []string {
	list, _ := v.([]any)
	out := make([]string, 0, len(list))
	for _, s := range list {
		str, _ := s.(string)
		out = append(out, str)
	}
	return out
}
