-- Worker heartbeat materialization (plan M2a decision 12); an older heartbeat never overwrites a newer one.
-- name: UpsertDeviceStatus :exec
-- A health without revoke_capabilities keeps the last reported value: the device could not ask paddock-revoke this
-- time (PDK-009, review round 1), which must not change the volumes of its tokens.
-- event_seq_high is taken as reported, never the greater one: an agent whose state was reset reports a lower number
-- (plan M8b decision 12).
-- The reboot columns (plan M20 decision 18): nothing is pending while reboot_required is false; the pending time is the
-- agent's reboot.pending_since, else the stored one, else this check-in's time; due time and deferrals are the agent's
-- reboot object, NULL without one.
INSERT INTO device_status (device_id, organization_id, last_contact_at, applied_bundle_version, agent_version, last_seq, health,
                           schema_versions, arch, components_outdated, clock_offset_s, event_seq_high,
                           reboot_pending_since, reboot_due_at, reboot_deferrals_used)
VALUES (@device_id, @organization_id, @last_contact_at, @applied_bundle_version, @agent_version, @last_seq, @health,
        @schema_versions, @arch, @components_outdated::text[], @clock_offset_s, @event_seq_high,
        CASE WHEN @reboot_required::boolean THEN coalesce(sqlc.narg(reboot_pending_since)::timestamptz, @last_contact_at) END,
        CASE WHEN @reboot_required::boolean THEN sqlc.narg(reboot_due_at)::timestamptz END,
        CASE WHEN @reboot_required::boolean THEN sqlc.narg(reboot_deferrals_used)::int END)
ON CONFLICT (device_id) DO UPDATE
SET last_contact_at = EXCLUDED.last_contact_at, applied_bundle_version = EXCLUDED.applied_bundle_version,
    agent_version = EXCLUDED.agent_version, last_seq = greatest(device_status.last_seq, EXCLUDED.last_seq),
    health = CASE
      WHEN NOT (EXCLUDED.health ? 'revoke_capabilities') AND device_status.health ? 'revoke_capabilities'
      THEN EXCLUDED.health || jsonb_build_object('revoke_capabilities', device_status.health -> 'revoke_capabilities')
      ELSE EXCLUDED.health END,
    schema_versions = EXCLUDED.schema_versions, arch = EXCLUDED.arch, components_outdated = EXCLUDED.components_outdated,
    clock_offset_s = EXCLUDED.clock_offset_s, event_seq_high = EXCLUDED.event_seq_high,
    reboot_pending_since = CASE WHEN @reboot_required::boolean
      THEN coalesce(sqlc.narg(reboot_pending_since)::timestamptz, device_status.reboot_pending_since, EXCLUDED.last_contact_at) END,
    reboot_due_at = EXCLUDED.reboot_due_at, reboot_deferrals_used = EXCLUDED.reboot_deferrals_used
WHERE device_status.last_contact_at IS NULL OR device_status.last_contact_at <= EXCLUDED.last_contact_at;

-- The agent version the device reported last; '' before its first check-in.
-- name: GetDeviceAgentVersion :one
SELECT coalesce((SELECT agent_version FROM device_status WHERE device_id = @device_id), '')::text AS agent_version;

-- The clock state of a device (plan M8b decision 14): the offset of its newest materialized check-in and since when
-- its clock drifts.
-- name: GetDeviceClockState :one
SELECT clock_offset_s, clock_drift_since, last_contact_at FROM device_status WHERE device_id = @device_id;

-- Opens a clock drift episode; no row when one is open already or the offset is no longer beyond the threshold (the
-- claim of device.clock_drift): the update re-checks the offset a check-in committed after the claim read it (PDK-418).
-- name: SetClockDrift :execrows
UPDATE device_status SET clock_drift_since = @now
WHERE device_id = @device_id AND clock_drift_since IS NULL AND abs(clock_offset_s) > @threshold_s::bigint;

-- Closes the clock drift episode; no row when none is open or the offset is no longer within the threshold (the claim
-- of device.clock_drift_cleared, re-checked like SetClockDrift).
-- name: ClearClockDrift :execrows
UPDATE device_status SET clock_drift_since = NULL
WHERE device_id = @device_id AND clock_drift_since IS NOT NULL AND abs(clock_offset_s) <= @threshold_s::bigint;

-- Device events are deduplicated by (device_id, event_seq) (plan M2a decision 14); received_at is the gateway's
-- receipt time of the event's batch (plan M8b amendment of 2026-10-24).
-- name: InsertDeviceEventSeen :execrows
INSERT INTO device_event_seen (device_id, event_seq, organization_id, received_at)
VALUES (@device_id, @event_seq, @organization_id, @received_at)
ON CONFLICT DO NOTHING;

-- A range of event sequence numbers the agent admits it dropped (agent.events_dropped, plan M8b decision 19): no gap.
-- name: InsertDeviceEventDropped :exec
INSERT INTO device_event_dropped (device_id, from_seq, to_seq, organization_id)
VALUES (@device_id, @from_seq, @to_seq, @organization_id)
ON CONFLICT DO NOTHING;

-- The latest login.* or sudo.* event of a device per area (plan M3b decision 17); an older event never overwrites a
-- newer one. A device whose heartbeat was not materialized yet gets its status row here.
-- name: SetDeviceLoginState :exec
INSERT INTO device_status (device_id, organization_id, login_state)
VALUES (@device_id, @organization_id, jsonb_build_object(@area::text, @state::jsonb))
ON CONFLICT (device_id) DO UPDATE
SET login_state = device_status.login_state || jsonb_build_object(@area::text, @state::jsonb)
WHERE (device_status.login_state -> @area::text) IS NULL
   OR (device_status.login_state -> @area::text ->> 'occurred_at')::timestamptz <= (@state::jsonb ->> 'occurred_at')::timestamptz;

-- The newest network.* event of each WireGuard profile of a device (plan M22 decision 101 point 5, the pattern of
-- SetDeviceLoginState per area): one key per profile ID; an older event never replaces the newer one of its profile and
-- never touches another profile's value. A device whose heartbeat was not materialized yet gets its status row here.
-- name: SetDeviceNetworkState :exec
INSERT INTO device_status (device_id, organization_id, network_state)
VALUES (@device_id, @organization_id, jsonb_build_object(@profile_id::text, @state::jsonb))
ON CONFLICT (device_id) DO UPDATE
SET network_state = jsonb_set(coalesce(device_status.network_state, '{}'::jsonb), ARRAY[@profile_id::text], @state::jsonb)
WHERE device_status.network_state -> @profile_id::text IS NULL
   OR (device_status.network_state -> @profile_id::text ->> 'occurred_at')::timestamptz
      <= (@state::jsonb ->> 'occurred_at')::timestamptz;

-- Whether the device's network_state holds a value for the profile (decision 101 point 5: a network.profile_enabled is
-- stored only for a profile that has one).
-- name: DeviceNetworkStateHas :one
SELECT coalesce((SELECT network_state -> @profile_id::text IS NOT NULL FROM device_status WHERE device_id = @device_id), false)::boolean;
