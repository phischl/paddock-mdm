-- The WireGuard guard's server side (plan M22 decision 63 as amended by decision 101 point 5, ADR 0066 decision 9;
-- ticket PDK-1346). device_status gets network_state, an object keyed by WireGuard profile ID whose values are the
-- newest network.* event of that profile (the pattern of login_state per area), and the attention kind
-- network_profile_disabled lists an active device, with one row, while any of those values is network.profile_disabled:
-- since is the earliest of their occurred_at, detail their number. The function is replaced with its newest body
-- (00201, PDK-1184c) plus network_state in the materialized status CTE and this one branch, and no other change; its
-- signature, SECURITY INVOKER, settings and grants stay, so the view attention_condition is unchanged. The branch reads
-- only the status CTE, which every execution materializes already, so no table is read for it and no index is needed.
-- paddock_api and paddock_worker read device_status already (00003); the worker writes it. Forward-only: there is no
-- Down migration.
-- +goose Up
ALTER TABLE device_status ADD COLUMN network_state jsonb;

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION paddock_attention_conditions()
  RETURNS TABLE (kind text, device_id uuid, hostname text, since timestamptz, detail text, id text,
                 device_state text, os_release jsonb, last_contact_at timestamptz)
  LANGUAGE plpgsql STABLE SECURITY INVOKER
  SET search_path = pg_catalog, public, pg_temp
  SET enable_nestloop = off
AS $fn$
BEGIN
  RETURN QUERY EXECUTE $q$
  WITH d AS MATERIALIZED (
    SELECT id, organization_id, hostname, state, state_changed_at, enrolled_at, enrollment_method, config_mode,
           config_mode_changed_at, os_release, uninstall_requested_at, uninstall_mode, uninstall_command_id, uninstalled_at
    FROM device),
  s AS MATERIALIZED (
    SELECT device_id, presumed_lost_at, last_contact_at, agent_version, agent_version_key, login_state,
           applied_bundle_version, clock_drift_since, clock_offset_s, reboot_pending_since,
           health -> 'disk' ->> 'state' AS disk_state, network_state
    FROM device_status),
  u AS (
  SELECT a.kind, d.id AS device_id, d.hostname, a.raised_at AS since, ''::text AS detail, (a.kind || ':' || a.id::text)::text AS id
  FROM device_alert a JOIN d ON d.id = a.device_id
  WHERE a.cleared_at IS NULL AND d.state = 'active'
  UNION ALL
  SELECT 'presumed_lost', d.id, d.hostname, s.presumed_lost_at, '', 'presumed_lost:' || d.id::text
  FROM d JOIN s ON s.device_id = d.id
  WHERE d.state = 'active' AND s.presumed_lost_at IS NOT NULL
  UNION ALL
  SELECT 'quarantined', d.id, d.hostname, d.state_changed_at, '', 'quarantined:' || d.id::text
  FROM d WHERE d.state = 'quarantined'
  UNION ALL
  SELECT 'disk_not_compliant', d.id, d.hostname, coalesce(s.last_contact_at, d.state_changed_at), s.disk_state,
    'disk_not_compliant:' || d.id::text
  FROM d JOIN s ON s.device_id = d.id
  WHERE d.state = 'active' AND s.disk_state IS NOT NULL AND s.disk_state <> 'compliant'
  UNION ALL
  SELECT 'agent_outdated', d.id, d.hostname, coalesce(s.last_contact_at, d.state_changed_at), s.agent_version,
    'agent_outdated:' || d.id::text
  FROM d JOIN s ON s.device_id = d.id
  CROSS JOIN (SELECT (SELECT paddock_version_key(paddock_current_agent_version())) COLLATE "C" AS version_key) r
  WHERE d.state = 'active' AND r.version_key IS NOT NULL AND s.agent_version IS NOT NULL
    AND coalesce(s.agent_version_key < r.version_key, true)
  UNION ALL
  SELECT replace(s.login_state -> area.name ->> 'type', '.', '_'), d.id, d.hostname,
    coalesce((s.login_state -> area.name ->> 'occurred_at')::timestamptz, d.state_changed_at), coalesce(s.login_state -> area.name -> 'params' ->> 'stage', ''),
    area.name || '_apply_failed:' || d.id::text
  FROM d JOIN s ON s.device_id = d.id
  CROSS JOIN (VALUES ('login'), ('sudo')) AS area(name)
  WHERE d.state = 'active' AND s.login_state -> area.name ->> 'type' IN ('login.apply_failed', 'sudo.apply_failed')
  UNION ALL
  SELECT CASE WHEN r.status = 'expired' THEN 'revocation_expired' ELSE 'revocation_pending' END, d.id, d.hostname,
    CASE WHEN r.status = 'expired' THEN coalesce(r.finished_at, r.requested_at) ELSE r.requested_at END, r.action || ':' || r.status,
    'revocation:' || r.id::text
  FROM revocation_request r JOIN d ON d.id = r.device_id
  WHERE r.action IN ('lock', 'destroy')
    AND (r.status IN ('requested', 'approved', 'issued', 'delivered')
         OR (r.status = 'expired' AND coalesce(r.finished_at, r.requested_at) > now() - interval '30 days'))
  UNION ALL
  SELECT 'agent_rollback_pending', d.id, d.hostname, f.reported_at, f.version, 'agent_rollback_pending:' || d.id::text
  FROM agent_update_report f JOIN d ON d.id = f.device_id JOIN s ON s.device_id = d.id
  WHERE f.outcome = 'rollback_failed' AND d.state = 'active' AND s.agent_version = f.version
    AND NOT EXISTS (SELECT 1 FROM agent_update_report b
                    WHERE b.device_id = f.device_id AND b.version = f.version AND b.outcome = 'rolled_back')
  UNION ALL
  SELECT 'agent_not_running', d.id, d.hostname, r.alerted_at, '', 'agent_not_running:' || d.id::text
  FROM inventory_policy_result r JOIN d ON d.id = r.device_id
  WHERE d.state = 'active' AND r.policy_key = 'paddock_agent_running' AND NOT r.passing AND r.alerted_at IS NOT NULL
  UNION ALL
  SELECT 'uninstall_pending', d.id, d.hostname, d.uninstall_requested_at, d.uninstall_mode || ':' || c.status,
    'uninstall_pending:' || d.id::text
  FROM d JOIN device_command c ON c.id = d.uninstall_command_id
  WHERE d.state = 'active' AND d.uninstall_requested_at IS NOT NULL AND d.uninstalled_at IS NULL
  UNION ALL
  SELECT 'config_behind', d.id, d.hostname, b.created_at,
    coalesce(s.applied_bundle_version, 0)::text || ' < ' || b.version::text, 'config_behind:' || d.id::text
  FROM d JOIN s ON s.device_id = d.id
  JOIN (SELECT DISTINCT ON (device_id) device_id, version, created_at FROM bundle ORDER BY device_id, version DESC) b ON b.device_id = d.id
  WHERE d.state = 'active'
    AND b.created_at < now() - interval '1 hour'
    AND s.last_contact_at > b.created_at + interval '1 hour'
    AND coalesce(s.applied_bundle_version, 0) < b.version
  UNION ALL
  SELECT 'disk_conversion_failed', d.id, d.hostname, c.phase_at,
    coalesce(c.failure_stage, '') || ':' || coalesce(c.failure_reason, ''), 'disk_conversion_failed:' || c.id::text
  FROM (SELECT DISTINCT ON (device_id) id, device_id, phase, phase_at, failure_stage, failure_reason
        FROM device_disk_conversion
        ORDER BY device_id, (phase IN ('requested','prepared','encrypting')) DESC, phase_at DESC, id DESC) c
  JOIN d ON d.id = c.device_id
  WHERE d.state = 'active' AND c.phase = 'failed'
  UNION ALL
  SELECT 'clock_drift', d.id, d.hostname, s.clock_drift_since, s.clock_offset_s::text || ' s', 'clock_drift:' || d.id::text
  FROM d JOIN s ON s.device_id = d.id
  WHERE d.state = 'active' AND s.clock_drift_since IS NOT NULL
  UNION ALL
  SELECT 'event_gap', d.id, d.hostname, g.reported_at, g.from_seq::text || '-' || g.to_seq::text, 'event_gap:' || g.id::text
  FROM device_event_gap g JOIN d ON d.id = g.device_id
  WHERE d.state = 'active' AND g.reported_at IS NOT NULL AND g.filled_at IS NULL
  UNION ALL
  SELECT 'report_only', d.id, d.hostname, coalesce(d.config_mode_changed_at, d.enrolled_at), d.enrollment_method,
    'report_only:' || d.id::text
  FROM d
  WHERE d.state = 'active' AND d.config_mode = 'report_only'
  UNION ALL
  -- detail is the number of the device's open requests; since the oldest of them.
  SELECT 'software_requests_open', d.id, d.hostname, r.since, r.open::text, 'software_requests_open:' || d.id::text
  FROM (SELECT device_id, min(requested_at) AS since, count(*) AS open
        FROM software_request WHERE state = 'requested' GROUP BY device_id) r
  JOIN d ON d.id = r.device_id
  WHERE d.state = 'active'
  UNION ALL
  -- detail is the number of the device's findings open longer than their severity's SLA (days open, floored, above
  -- the SLA days); since the moment the first of them crossed it.
  SELECT 'patch_sla_breached', d.id, d.hostname, b.since, b.breached::text, 'patch_sla_breached:' || d.id::text
  FROM (SELECT f.device_id, min(f.first_seen_at + interval '24 hours' * (x.days + 1)) AS since, count(*) AS breached
        FROM vulnerability_finding f
        JOIN organization_patch_sla s ON s.organization_id = f.organization_id
        CROSS JOIN LATERAL (SELECT CASE f.severity WHEN 'critical' THEN s.critical_days WHEN 'high' THEN s.high_days
                                   WHEN 'medium' THEN s.medium_days WHEN 'low' THEN s.low_days ELSE 0 END AS days) x
        WHERE f.fixed_version IS NOT NULL AND x.days > 0 AND f.first_seen_at + interval '24 hours' * (x.days + 1) <= now()
        GROUP BY f.device_id) b
  JOIN d ON d.id = b.device_id
  WHERE d.state = 'active'
  UNION ALL
  -- detail is the number of the device's stored baseline results (bl_*) failing for more than 24 hours; since the
  -- moment the first of them crossed it. Results of an organization without the baseline or of an excepted check are
  -- not stored (plan M21 decision 8), so no row exists for them.
  SELECT 'baseline_failed', d.id, d.hostname, b.since, b.failing::text, 'baseline_failed:' || d.id::text
  FROM (SELECT r.device_id, min(r.failing_since + interval '24 hours') AS since, count(*) AS failing
        FROM inventory_policy_result r
        WHERE r.policy_key LIKE 'bl\_%' AND NOT r.passing AND r.failing_since < now() - interval '24 hours'
        GROUP BY r.device_id) b
  JOIN d ON d.id = b.device_id
  WHERE d.state = 'active'
  UNION ALL
  -- detail is the number of whole days the restart has been pending; since the moment it crossed the device's resolved
  -- deadline: the largest deadline_days of the device's group overrides, else the organization's, else 7 (the deadline
  -- rule of reboot.Resolve, ADR 0058 decision 1). It applies whatever the mode, so an auditor sees it with the mode off.
  SELECT 'reboot_overdue', d.id, d.hostname, s.reboot_pending_since + interval '24 hours' * x.deadline_days,
    floor(extract(epoch FROM now() - s.reboot_pending_since) / 86400)::int::text, 'reboot_overdue:' || d.id::text
  FROM d JOIN s ON s.device_id = d.id
  CROSS JOIN LATERAL (SELECT coalesce(
      (SELECT max(p.deadline_days) FROM device_group_member m
       JOIN device_group_reboot_policy p ON p.device_group_id = m.device_group_id AND p.organization_id = m.organization_id
       WHERE m.device_id = d.id),
      (SELECT o.deadline_days FROM organization_reboot_settings o WHERE o.organization_id = d.organization_id),
      7) AS deadline_days) x
  WHERE d.state = 'active' AND s.reboot_pending_since IS NOT NULL
    AND s.reboot_pending_since < now() - interval '24 hours' * x.deadline_days
  UNION ALL
  -- since is when device.tamper_fleetd_silent was recorded for the current silence; the condition ends when the watch
  -- clears fleet_silent_reported_at (fleetd answers again).
  SELECT 'fleetd_silent', d.id, d.hostname, i.fleet_silent_reported_at, '', 'fleetd_silent:' || d.id::text
  FROM device_inventory_ref i JOIN d ON d.id = i.device_id
  WHERE d.state = 'active' AND i.fleet_silent_reported_at IS NOT NULL
  UNION ALL
  -- since is when device.tamper_agent_binary_changed was recorded for the current failure; the condition ends when the
  -- policy passes again (UpsertPolicyResult clears alerted_at).
  SELECT 'agent_binary_changed', d.id, d.hostname, r.alerted_at, '', 'agent_binary_changed:' || d.id::text
  FROM inventory_policy_result r JOIN d ON d.id = r.device_id
  WHERE d.state = 'active' AND r.policy_key = 'paddock_agent_binary_known' AND NOT r.passing
    AND r.alerted_at IS NOT NULL
  UNION ALL
  -- since is when the compiler first refused the device's next bundle as too large in the current series (the
  -- compile_warning row keeps its created_at); the condition ends when a bundle is published again, whose warnings
  -- replace the row.
  SELECT 'bundle_too_large', d.id, d.hostname, w.created_at, coalesce(w.params ->> 'bytes', ''), 'bundle_too_large:' || d.id::text
  FROM compile_warning w JOIN d ON d.id = w.device_id
  WHERE d.state = 'active' AND w.code = 'bundle_too_large'
  UNION ALL
  -- detail is the number of the device's resources failing with a change trigger; since is the oldest occurred_at
  -- among them, which every apply report upserts, so it is when the device last reported the failing trigger, not the
  -- first failure (plan M22 decision 78). The row leaves when a report marks the resource drift_corrected or applied,
  -- or a newer report no longer names it.
  SELECT 'trigger_failed', d.id, d.hostname, min(r.occurred_at), count(*)::text, 'trigger_failed:' || d.id::text
  FROM device_resource_status r JOIN d ON d.id = r.device_id
  WHERE d.state = 'active' AND r.status = 'failed' AND r.message LIKE 'trigger_failed:%'
  GROUP BY d.id, d.hostname
  UNION ALL
  -- detail is the number of the device's carried network profiles; since is the oldest created_at, which the compiler
  -- keeps while the same resource stays carried, so it is when the carry began (plan M22 decisions 85, 91).
  SELECT 'secrets_carried', d.id, d.hostname, h.since, h.carried::text, 'secrets_carried:' || d.id::text
  FROM (SELECT device_id, min(created_at) AS since, count(*) AS carried FROM compile_warning
        WHERE code = 'secrets_carried' GROUP BY device_id) h
  JOIN d ON d.id = h.device_id
  WHERE d.state = 'active'
  UNION ALL
  -- detail is the number of the device's WireGuard profiles whose newest event is network.profile_disabled; since is
  -- the earliest occurred_at among them. The row leaves when every such profile has a newer network.profile_enabled
  -- (plan M22 decision 101 point 5).
  SELECT 'network_profile_disabled', d.id, d.hostname, n.since, n.profiles::text, 'network_profile_disabled:' || d.id::text
  FROM d JOIN s ON s.device_id = d.id
  CROSS JOIN LATERAL (
    SELECT min((e.value ->> 'occurred_at')::timestamptz) AS since, count(*) AS profiles
    FROM jsonb_each(s.network_state) e WHERE e.value ->> 'type' = 'network.profile_disabled') n
  WHERE d.state = 'active' AND s.network_state IS NOT NULL AND n.profiles > 0
  )
  SELECT u.kind, u.device_id, u.hostname, u.since, u.detail, u.id, d.state, d.os_release, s.last_contact_at
  FROM u JOIN d ON d.id = u.device_id LEFT JOIN s ON s.device_id = u.device_id
  $q$;
END
$fn$;
-- +goose StatementEnd

-- +goose Down
