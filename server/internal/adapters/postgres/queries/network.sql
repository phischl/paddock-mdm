-- Network profiles (PDK-1187, plan M22 decisions 25 to 29 and 58). The tenant policy limits every statement to the
-- organization of the transaction. A profile names a configuration secret by ID only; its value is never read here.

-- name: InsertNetworkCACertificate :one
INSERT INTO network_ca_certificate (id, organization_id, device_group_id, name, pem, fingerprint_sha256, not_after, updated_by)
VALUES (@id, @organization_id, sqlc.narg(device_group_id), @name, @pem, @fingerprint_sha256, @not_after, sqlc.narg(updated_by))
RETURNING *;

-- name: GetNetworkCACertificate :one
SELECT * FROM network_ca_certificate WHERE id = @id;

-- name: GetNetworkCACertificateForUpdate :one
SELECT * FROM network_ca_certificate WHERE id = @id FOR UPDATE;

-- name: UpdateNetworkCACertificate :one
UPDATE network_ca_certificate SET device_group_id = sqlc.narg(device_group_id), name = @name, pem = @pem,
  fingerprint_sha256 = @fingerprint_sha256, not_after = @not_after, updated_at = now(), updated_by = sqlc.narg(updated_by)
WHERE id = @id
RETURNING *;

-- name: DeleteNetworkCACertificate :execrows
DELETE FROM network_ca_certificate WHERE id = @id;

-- name: CountWiFiProfilesUsingCA :one
-- The Wi-Fi profiles whose EAP settings name the CA certificate; the CA cannot be deleted while there are any.
SELECT count(*) FROM network_wifi_profile WHERE eap->>'ca_certificate_id' = @ca_certificate_id::text;

-- name: CountDevicesPublishingCA :one
-- The devices whose published bundle still carries the CA certificate in the stored copy of a Wi-Fi profile (plan M22
-- decision 89); the CA cannot be deleted while there are any.
-- Retired and rejected devices do not count (PDK-1422); a quarantined device can come back and still does.
SELECT count(DISTINCT u.device_id) FROM device_published_secret_use u JOIN device d ON d.id = u.device_id
WHERE d.state IN ('active', 'quarantined') AND u.spec -> 'ca' ->> 'id' = @ca_certificate_id::text;

-- name: ListDevicesPublishingCA :many
-- The first devices by hostname whose published bundle still carries the CA certificate, for the problem detail of a
-- refused deletion.
SELECT d.id, d.hostname FROM device d
WHERE d.state IN ('active', 'quarantined')
  AND EXISTS (SELECT 1 FROM device_published_secret_use u WHERE u.device_id = d.id AND u.spec -> 'ca' ->> 'id' = @ca_certificate_id::text)
ORDER BY d.hostname, d.id
LIMIT @max_rows;

-- name: InsertNetworkWiFiProfile :one
INSERT INTO network_wifi_profile (id, organization_id, device_group_id, name, ssid, hidden, autoconnect, security,
  psk_secret_id, eap, updated_by)
VALUES (@id, @organization_id, sqlc.narg(device_group_id), @name, @ssid, @hidden, @autoconnect, @security,
  sqlc.narg(psk_secret_id), sqlc.narg(eap), sqlc.narg(updated_by))
RETURNING *;

-- name: GetNetworkWiFiProfile :one
SELECT * FROM network_wifi_profile WHERE id = @id;

-- name: GetNetworkWiFiProfileForUpdate :one
SELECT * FROM network_wifi_profile WHERE id = @id FOR UPDATE;

-- name: UpdateNetworkWiFiProfile :one
UPDATE network_wifi_profile SET device_group_id = sqlc.narg(device_group_id), name = @name, ssid = @ssid,
  hidden = @hidden, autoconnect = @autoconnect, security = @security, psk_secret_id = sqlc.narg(psk_secret_id),
  eap = sqlc.narg(eap), updated_at = now(), updated_by = sqlc.narg(updated_by)
WHERE id = @id
RETURNING *;

-- name: DeleteNetworkWiFiProfile :execrows
DELETE FROM network_wifi_profile WHERE id = @id;

-- name: InsertNetworkWireGuardProfile :one
INSERT INTO network_wireguard_profile (id, organization_id, device_group_id, name, address_pool, dns, autoconnect,
  peer_public_key, peer_endpoint, peer_allowed_ips, peer_persistent_keepalive, preshared_key_secret_id, updated_by)
VALUES (@id, @organization_id, sqlc.narg(device_group_id), @name, @address_pool, @dns, @autoconnect,
  @peer_public_key, @peer_endpoint, @peer_allowed_ips, @peer_persistent_keepalive, sqlc.narg(preshared_key_secret_id),
  sqlc.narg(updated_by))
RETURNING *;

-- name: GetNetworkWireGuardProfile :one
SELECT * FROM network_wireguard_profile WHERE id = @id;

-- Whether a WireGuard profile of the organization in the context has the ID (the worker stores a guard event only
-- for such a profile, plan M22 decision 101 point 5).
-- name: WireGuardProfileExists :one
SELECT EXISTS (SELECT 1 FROM network_wireguard_profile WHERE id = @id);

-- name: GetNetworkWireGuardProfileForUpdate :one
SELECT * FROM network_wireguard_profile WHERE id = @id FOR UPDATE;

-- name: UpdateNetworkWireGuardProfile :one
-- device_group_id and address_pool never change after creation (decision 25).
UPDATE network_wireguard_profile SET name = @name, dns = @dns, autoconnect = @autoconnect,
  peer_public_key = @peer_public_key, peer_endpoint = @peer_endpoint, peer_allowed_ips = @peer_allowed_ips,
  peer_persistent_keepalive = @peer_persistent_keepalive, preshared_key_secret_id = sqlc.narg(preshared_key_secret_id),
  updated_at = now(), updated_by = sqlc.narg(updated_by)
WHERE id = @id
RETURNING *;

-- name: DeleteNetworkWireGuardProfile :execrows
DELETE FROM network_wireguard_profile WHERE id = @id;

-- name: CountWireGuardPeersOfProfile :one
SELECT count(*) FROM network_wireguard_peer WHERE profile_id = @profile_id;

-- name: CountNetworkProfilesOfDeviceGroup :one
-- The network profiles that name a device group; their foreign keys refuse the group's deletion (decision 25).
SELECT (SELECT count(*) FROM network_ca_certificate c WHERE c.device_group_id = @device_group_id)
  + (SELECT count(*) FROM network_wifi_profile f WHERE f.device_group_id = @device_group_id)
  + (SELECT count(*) FROM network_wireguard_profile w WHERE w.device_group_id = @device_group_id);

-- List queries (ADR 0018): one ascending and one descending ORDER BY branch per allowed sort value, id as tie-breaker.

-- name: ListNetworkCACertificates :many
SELECT * FROM network_ca_certificate
WHERE (sqlc.narg(q_pattern)::text IS NULL OR name ILIKE sqlc.narg(q_pattern)::text ESCAPE '\')
  AND (sqlc.narg(device_group_id)::uuid IS NULL OR device_group_id = sqlc.narg(device_group_id)::uuid)
ORDER BY
  CASE WHEN @sort::text = 'name' THEN name END ASC,
  CASE WHEN @sort::text = '-name' THEN name END DESC,
  CASE WHEN @sort::text = 'not_after' THEN not_after END ASC,
  CASE WHEN @sort::text = '-not_after' THEN not_after END DESC,
  CASE WHEN @sort::text = 'updated_at' THEN updated_at END ASC,
  CASE WHEN @sort::text = '-updated_at' THEN updated_at END DESC,
  id
LIMIT @max_rows OFFSET @skip_rows;

-- name: CountNetworkCACertificates :one
SELECT count(*) FROM (
  SELECT 1 FROM network_ca_certificate
  WHERE (sqlc.narg(q_pattern)::text IS NULL OR name ILIKE sqlc.narg(q_pattern)::text ESCAPE '\')
    AND (sqlc.narg(device_group_id)::uuid IS NULL OR device_group_id = sqlc.narg(device_group_id)::uuid)
  LIMIT @count_limit
) matching;

-- name: ListNetworkWiFiProfiles :many
SELECT * FROM network_wifi_profile
WHERE (sqlc.narg(q_pattern)::text IS NULL OR name ILIKE sqlc.narg(q_pattern)::text ESCAPE '\'
    OR ssid ILIKE sqlc.narg(q_pattern)::text ESCAPE '\')
  AND (sqlc.narg(device_group_id)::uuid IS NULL OR device_group_id = sqlc.narg(device_group_id)::uuid)
ORDER BY
  CASE WHEN @sort::text = 'name' THEN name END ASC,
  CASE WHEN @sort::text = '-name' THEN name END DESC,
  CASE WHEN @sort::text = 'ssid' THEN ssid END ASC,
  CASE WHEN @sort::text = '-ssid' THEN ssid END DESC,
  CASE WHEN @sort::text = 'updated_at' THEN updated_at END ASC,
  CASE WHEN @sort::text = '-updated_at' THEN updated_at END DESC,
  id
LIMIT @max_rows OFFSET @skip_rows;

-- name: CountNetworkWiFiProfiles :one
SELECT count(*) FROM (
  SELECT 1 FROM network_wifi_profile
  WHERE (sqlc.narg(q_pattern)::text IS NULL OR name ILIKE sqlc.narg(q_pattern)::text ESCAPE '\'
      OR ssid ILIKE sqlc.narg(q_pattern)::text ESCAPE '\')
    AND (sqlc.narg(device_group_id)::uuid IS NULL OR device_group_id = sqlc.narg(device_group_id)::uuid)
  LIMIT @count_limit
) matching;

-- name: ListNetworkWireGuardProfiles :many
SELECT * FROM network_wireguard_profile
WHERE (sqlc.narg(q_pattern)::text IS NULL OR name ILIKE sqlc.narg(q_pattern)::text ESCAPE '\')
  AND (sqlc.narg(device_group_id)::uuid IS NULL OR device_group_id = sqlc.narg(device_group_id)::uuid)
ORDER BY
  CASE WHEN @sort::text = 'name' THEN name END ASC,
  CASE WHEN @sort::text = '-name' THEN name END DESC,
  CASE WHEN @sort::text = 'updated_at' THEN updated_at END ASC,
  CASE WHEN @sort::text = '-updated_at' THEN updated_at END DESC,
  id
LIMIT @max_rows OFFSET @skip_rows;

-- name: CountNetworkWireGuardProfiles :one
SELECT count(*) FROM (
  SELECT 1 FROM network_wireguard_profile
  WHERE (sqlc.narg(q_pattern)::text IS NULL OR name ILIKE sqlc.narg(q_pattern)::text ESCAPE '\')
    AND (sqlc.narg(device_group_id)::uuid IS NULL OR device_group_id = sqlc.narg(device_group_id)::uuid)
  LIMIT @count_limit
) matching;

-- The compiler's reads, in the compile's one snapshot (decision 29).

-- name: ListNetworkCACertificatesForCompile :many
SELECT id, device_group_id, name, pem FROM network_ca_certificate ORDER BY id;

-- name: ListNetworkWiFiProfilesForCompile :many
SELECT id, device_group_id, name, ssid, hidden, autoconnect, security, psk_secret_id, eap FROM network_wifi_profile ORDER BY id;

-- name: ListWireGuardProfilesForDevice :many
-- The WireGuard profiles a device receives (decisions 29, 49, 50 and 58): the device is active and not uninstalled, it
-- is in the profile's audience, its peer row (when one exists) is not revoked by an administrator, and no Lock or
-- Destroy request blocks it: one that is not cancelled and whose ID the device's VPN clearance does not hold (decision
-- 98; the COALESCE makes a device without a clearance row blocked by every such request, a time never decides). This
-- is the one place that decides it; the compiler passes the devices of a compile, the worker one device. key_epoch is the row's, else 1; address is the row's address with the pool's prefix
-- length once the row holds a public key, else "".
SELECT d.id AS device_id, w.id AS profile_id, w.name, w.dns, w.autoconnect, w.peer_public_key, w.peer_endpoint,
  w.peer_allowed_ips, w.peer_persistent_keepalive, w.preshared_key_secret_id,
  (p.device_id IS NOT NULL)::bool AS has_peer,
  COALESCE(p.key_epoch, 1)::bigint AS key_epoch,
  (CASE WHEN p.public_key IS NOT NULL THEN host(p.address) || '/' || masklen(w.address_pool) ELSE '' END)::text AS address
FROM device d
JOIN network_wireguard_profile w ON w.organization_id = d.organization_id
LEFT JOIN network_wireguard_peer p ON p.profile_id = w.id AND p.device_id = d.id
WHERE d.id = ANY(@device_ids::uuid[])
  AND d.state = 'active' AND d.uninstalled_at IS NULL
  AND (w.device_group_id IS NULL OR EXISTS (SELECT 1 FROM device_group_member m
    WHERE m.device_group_id = w.device_group_id AND m.device_id = d.id))
  AND p.admin_revoked_at IS NULL
  AND NOT EXISTS (SELECT 1 FROM revocation_request r
    WHERE r.device_id = d.id AND r.action IN ('lock','destroy') AND r.status <> 'cancelled'
      AND r.id <> ALL (COALESCE((SELECT c.cleared_request_ids FROM device_vpn_clearance c
        WHERE c.device_id = d.id), '{}'::uuid[])))
ORDER BY d.id, w.id;

-- name: ListWireGuardPoolUse :many
-- The prefix length of each profile's pool and its number of peer rows: a pool is exhausted when every host address
-- but the network, broadcast and first host address (the gateway's) has a row (decision 50).
SELECT w.id, masklen(w.address_pool)::int AS prefix_length,
  (SELECT count(*) FROM network_wireguard_peer p WHERE p.profile_id = w.id)::bigint AS peers
FROM network_wireguard_profile w ORDER BY w.id;

-- name: LockNetworkProfileName :exec
-- Serializes the writes of one profile name in the transaction's organization across Wi-Fi and WireGuard (plan M22
-- decision 95), so the check of the other kind and the write cannot interleave. Released at the end of the transaction.
SELECT pg_advisory_xact_lock(hashtextextended('network_profile_name:' || current_setting('paddock.org_id') || ':' || @name::text, 0));

-- name: NetworkWiFiProfileNameExists :one
SELECT EXISTS (SELECT 1 FROM network_wifi_profile WHERE name = @name);

-- name: NetworkWireGuardProfileNameExists :one
SELECT EXISTS (SELECT 1 FROM network_wireguard_profile WHERE name = @name);

-- name: ListNetworkWireGuardProfileNames :many
-- Every WireGuard profile of the organization, for the interface-name check at create (plan M22 decision 94).
SELECT id, name FROM network_wireguard_profile ORDER BY id;

-- WireGuard peers (PDK-1345, plan M22 §3.5a).

-- name: ListEffectiveWireGuardPeers :many
-- The peers the gateway lets in (decision 49): exactly this condition decides the list, evaluated at every read, so a
-- retire, an uninstall, a quarantine, leaving the profile's group, a revocation and a Lock or Destroy request take
-- effect at the next fetch without a write of their own (decisions 56 and 58).
SELECT p.device_id, d.hostname, p.address, p.public_key::text AS public_key
FROM network_wireguard_peer p
JOIN device d ON d.id = p.device_id
JOIN network_wireguard_profile w ON w.id = p.profile_id
WHERE p.profile_id = @profile_id
  AND p.public_key IS NOT NULL AND p.admin_revoked_at IS NULL AND d.state = 'active' AND d.uninstalled_at IS NULL
  AND (w.device_group_id IS NULL OR EXISTS (SELECT 1 FROM device_group_member m
    WHERE m.device_group_id = w.device_group_id AND m.device_id = p.device_id))
  AND NOT EXISTS (SELECT 1 FROM revocation_request r
    WHERE r.device_id = p.device_id AND r.action IN ('lock','destroy') AND r.status <> 'cancelled'
      AND r.id <> ALL (COALESCE((SELECT c.cleared_request_ids FROM device_vpn_clearance c
        WHERE c.device_id = p.device_id), '{}'::uuid[])))
ORDER BY p.address;

-- name: LockWireGuardPool :exec
-- Serializes the address allocation of one profile (decision 50). An advisory lock instead of FOR UPDATE on the
-- profile row: the worker that allocates holds no UPDATE privilege on the profile, which FOR UPDATE would require.
SELECT pg_advisory_xact_lock(hashtextextended('wireguard_pool:' || CAST(@profile_id::uuid AS text), 0));

-- name: GetWireGuardPeerForUpdate :one
SELECT * FROM network_wireguard_peer WHERE profile_id = @profile_id AND device_id = @device_id FOR UPDATE;

-- name: WireGuardKeyInUse :one
-- Whether another row of the profile holds the key or retired it (decision 50 rule 6): a key retired because it may
-- have been copied never comes back on another device either.
SELECT EXISTS (SELECT 1 FROM network_wireguard_peer
  WHERE profile_id = @profile_id AND device_id <> @device_id
    AND (public_key = @public_key::text OR @public_key::text = ANY(retired_public_keys)))::bool;

-- name: ListWireGuardPeerAddresses :many
SELECT address FROM network_wireguard_peer WHERE profile_id = @profile_id ORDER BY address;

-- name: InsertWireGuardPeer :one
INSERT INTO network_wireguard_peer (profile_id, device_id, organization_id, address, public_key, key_updated_at,
  rejected_key_sha256)
VALUES (@profile_id, @device_id, @organization_id, @address, sqlc.narg(public_key),
  CASE WHEN sqlc.narg(public_key)::text IS NULL THEN NULL ELSE now() END, sqlc.narg(rejected_key_sha256))
RETURNING *;

-- name: StoreWireGuardPeerKey :one
-- Decision 50 rule 7: the previous key joins the retired keys, of which the newest 32 are kept.
UPDATE network_wireguard_peer SET
  retired_public_keys = CASE WHEN public_key IS NULL THEN retired_public_keys
    ELSE (retired_public_keys || public_key)[greatest(cardinality(retired_public_keys) - 30, 1):] END,
  public_key = @public_key, key_updated_at = now(), rotation_requested_at = NULL
WHERE profile_id = @profile_id AND device_id = @device_id
RETURNING *;

-- name: SetWireGuardPeerRejectedKey :exec
UPDATE network_wireguard_peer SET rejected_key_sha256 = @rejected_key_sha256
WHERE profile_id = @profile_id AND device_id = @device_id;

-- name: RevokeWireGuardPeer :exec
-- Decision 54 revoke: the stored key joins the retired keys and is cleared.
UPDATE network_wireguard_peer SET admin_revoked_at = now(), admin_revoked_by = sqlc.narg(admin_revoked_by),
  admin_revoked_reason = @admin_revoked_reason,
  retired_public_keys = CASE WHEN public_key IS NULL THEN retired_public_keys
    ELSE (retired_public_keys || public_key)[greatest(cardinality(retired_public_keys) - 30, 1):] END,
  public_key = NULL
WHERE profile_id = @profile_id AND device_id = @device_id;

-- name: ReinstateWireGuardPeer :exec
-- Decision 98 point 5: ends an administrator's revocation only; the device comes back only with a new key of the next
-- epoch. A Lock or Destroy block is cleared per device (UpsertDeviceVPNClearance), never here.
UPDATE network_wireguard_peer SET admin_revoked_at = NULL, admin_revoked_by = NULL, admin_revoked_reason = NULL,
  key_epoch = key_epoch + 1,
  retired_public_keys = CASE WHEN public_key IS NULL THEN retired_public_keys
    ELSE (retired_public_keys || public_key)[greatest(cardinality(retired_public_keys) - 30, 1):] END,
  public_key = NULL
WHERE profile_id = @profile_id AND device_id = @device_id;

-- name: RotateWireGuardPeerKey :exec
-- Decision 54 rotate-key: immediate also retires and clears the stored key at once.
UPDATE network_wireguard_peer SET key_epoch = key_epoch + 1, rotation_requested_at = now(),
  retired_public_keys = CASE WHEN NOT @immediate::bool OR public_key IS NULL THEN retired_public_keys
    ELSE (retired_public_keys || public_key)[greatest(cardinality(retired_public_keys) - 30, 1):] END,
  public_key = CASE WHEN @immediate::bool THEN NULL ELSE public_key END
WHERE profile_id = @profile_id AND device_id = @device_id;

-- name: RotateWireGuardProfileKeys :execrows
-- Decision 54 rotate-keys: the non-immediate rotation of every row of the profile that is not revoked.
UPDATE network_wireguard_peer SET key_epoch = key_epoch + 1, rotation_requested_at = now()
WHERE profile_id = @profile_id AND admin_revoked_at IS NULL;

-- name: RenewWireGuardPeersOfDevice :execrows
-- Decision 55: the immediate rotation of every row of the device that is not revoked (hand-over, quarantine resolved).
UPDATE network_wireguard_peer SET key_epoch = key_epoch + 1, rotation_requested_at = now(),
  retired_public_keys = CASE WHEN public_key IS NULL THEN retired_public_keys
    ELSE (retired_public_keys || public_key)[greatest(cardinality(retired_public_keys) - 30, 1):] END,
  public_key = NULL
WHERE device_id = @device_id AND admin_revoked_at IS NULL;

-- name: GetDeviceVPNLockState :one
-- Decision 98 point 3, run after LockDevice in the transaction of ReinstateDevice: the checks and both ID lists come
-- from this one statement so that they describe the same requests. An unknown status counts as open.
SELECT
  COALESCE(bool_or(r.status NOT IN ('cancelled','rejected','failed','expired','confirmed')), false)::bool AS open,
  COALESCE(bool_or(r.action = 'destroy' AND r.status = 'confirmed'), false)::bool AS destroyed,
  COALESCE(array_agg(r.id ORDER BY r.id) FILTER (WHERE r.status <> 'cancelled'), '{}')::uuid[] AS blocking_ids,
  COALESCE((SELECT c.cleared_request_ids FROM device_vpn_clearance c WHERE c.device_id = @device_id),
           '{}')::uuid[] AS cleared_ids
FROM revocation_request r
WHERE r.device_id = @device_id AND r.action IN ('lock','destroy');

-- name: UpsertDeviceVPNClearance :exec
-- Decision 98 point 6: the only writer of device_vpn_clearance; the whole array is replaced.
INSERT INTO device_vpn_clearance (device_id, organization_id, cleared_request_ids, updated_by)
VALUES (@device_id, @organization_id, @cleared_request_ids::uuid[], sqlc.narg(updated_by))
ON CONFLICT (device_id) DO UPDATE SET cleared_request_ids = EXCLUDED.cleared_request_ids,
  updated_at = now(), updated_by = EXCLUDED.updated_by;

-- name: GetDeviceVPNBlockingRevocation :one
-- Decision 98 point 8: the newest Lock or Destroy request that blocks the device's VPN access (requested_at only picks
-- which request is shown); no row when none does. Same predicate as ListWireGuardProfilesForDevice.
SELECT r.id FROM revocation_request r
WHERE r.device_id = @device_id AND r.action IN ('lock','destroy') AND r.status <> 'cancelled'
  AND r.id <> ALL (COALESCE((SELECT c.cleared_request_ids FROM device_vpn_clearance c
    WHERE c.device_id = @device_id), '{}'::uuid[]))
ORDER BY r.requested_at DESC, r.id DESC LIMIT 1;

-- name: SetWireGuardProfileExported :exec
UPDATE network_wireguard_profile SET exported_etag = @exported_etag, exported_at = now() WHERE id = @id;

-- name: ListWireGuardPeers :many
-- Decision 52: every row of the profile with its status, in the precedence revoked, lock_requested, device_inactive,
-- outside_audience, awaiting_key, active; blocking_revocation_id is the newest request that blocks it (decision 58).
SELECT v.device_id, v.hostname, v.address, v.public_key, v.key_epoch, v.key_updated_at, v.admin_revoked_at,
  v.admin_revoked_reason, v.blocking_revocation_id, v.status::text AS status
FROM (
  SELECT b.device_id, b.hostname, b.address, b.public_key, b.key_epoch, b.key_updated_at, b.admin_revoked_at,
    b.admin_revoked_reason, b.blocking_revocation_id,
    CASE WHEN b.admin_revoked_at IS NOT NULL THEN 'revoked'
      WHEN b.blocking_revocation_id IS NOT NULL THEN 'lock_requested'
      WHEN b.state <> 'active' OR b.uninstalled_at IS NOT NULL THEN 'device_inactive'
      WHEN NOT b.in_audience THEN 'outside_audience'
      WHEN b.public_key IS NULL THEN 'awaiting_key'
      ELSE 'active' END AS status
  FROM (
    SELECT p.device_id, d.hostname, p.address, p.public_key, p.key_epoch, p.key_updated_at, p.admin_revoked_at,
      p.admin_revoked_reason, d.state, d.uninstalled_at,
      (w.device_group_id IS NULL OR EXISTS (SELECT 1 FROM device_group_member m
        WHERE m.device_group_id = w.device_group_id AND m.device_id = p.device_id)) AS in_audience,
      rb.id AS blocking_revocation_id
    FROM network_wireguard_peer p
    JOIN device d ON d.id = p.device_id
    JOIN network_wireguard_profile w ON w.id = p.profile_id
    LEFT JOIN revocation_request rb ON rb.id = (SELECT r.id FROM revocation_request r
      WHERE r.device_id = p.device_id AND r.action IN ('lock','destroy') AND r.status <> 'cancelled'
        AND r.id <> ALL (COALESCE((SELECT c.cleared_request_ids FROM device_vpn_clearance c
        WHERE c.device_id = p.device_id), '{}'::uuid[]))
      ORDER BY r.requested_at DESC, r.id DESC LIMIT 1)
    WHERE p.profile_id = @profile_id
  ) b
) v
WHERE (sqlc.narg(q_pattern)::text IS NULL OR v.hostname ILIKE sqlc.narg(q_pattern)::text ESCAPE '\')
  AND (sqlc.narg(statuses)::text[] IS NULL OR v.status = ANY(sqlc.narg(statuses)::text[]))
  AND (sqlc.narg(device_id)::uuid IS NULL OR v.device_id = sqlc.narg(device_id)::uuid)
ORDER BY
  CASE WHEN @sort::text = 'hostname' THEN v.hostname END ASC,
  CASE WHEN @sort::text = '-hostname' THEN v.hostname END DESC,
  CASE WHEN @sort::text = 'address' THEN v.address END ASC,
  CASE WHEN @sort::text = '-address' THEN v.address END DESC,
  CASE WHEN @sort::text = 'key_updated_at' THEN v.key_updated_at END ASC,
  CASE WHEN @sort::text = '-key_updated_at' THEN v.key_updated_at END DESC,
  v.device_id
LIMIT @max_rows OFFSET @skip_rows;

-- name: CountWireGuardPeers :one
-- The status of ListWireGuardPeers, derived the same way.
SELECT count(*) FROM (
  SELECT 1 FROM (
    SELECT b.hostname,
      CASE WHEN b.admin_revoked_at IS NOT NULL THEN 'revoked'
        WHEN b.blocked THEN 'lock_requested'
        WHEN b.state <> 'active' OR b.uninstalled_at IS NOT NULL THEN 'device_inactive'
        WHEN NOT b.in_audience THEN 'outside_audience'
        WHEN b.public_key IS NULL THEN 'awaiting_key'
        ELSE 'active' END AS status
    FROM (
      SELECT d.hostname, p.public_key, p.admin_revoked_at, d.state, d.uninstalled_at,
        (w.device_group_id IS NULL OR EXISTS (SELECT 1 FROM device_group_member m
          WHERE m.device_group_id = w.device_group_id AND m.device_id = p.device_id)) AS in_audience,
        EXISTS (SELECT 1 FROM revocation_request r
          WHERE r.device_id = p.device_id AND r.action IN ('lock','destroy') AND r.status <> 'cancelled'
            AND r.id <> ALL (COALESCE((SELECT c.cleared_request_ids FROM device_vpn_clearance c
        WHERE c.device_id = p.device_id), '{}'::uuid[]))) AS blocked
      FROM network_wireguard_peer p
      JOIN device d ON d.id = p.device_id
      JOIN network_wireguard_profile w ON w.id = p.profile_id
      WHERE p.profile_id = @profile_id
    ) b
  ) v
  WHERE (sqlc.narg(q_pattern)::text IS NULL OR v.hostname ILIKE sqlc.narg(q_pattern)::text ESCAPE '\')
    AND (sqlc.narg(statuses)::text[] IS NULL OR v.status = ANY(sqlc.narg(statuses)::text[]))
  LIMIT @count_limit
) matching;
