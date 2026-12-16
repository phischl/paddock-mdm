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
SELECT count(DISTINCT device_id) FROM device_published_secret_use WHERE spec -> 'ca' ->> 'id' = @ca_certificate_id::text;

-- name: ListDevicesPublishingCA :many
-- The first devices by hostname whose published bundle still carries the CA certificate, for the problem detail of a
-- refused deletion.
SELECT d.id, d.hostname FROM device d
WHERE EXISTS (SELECT 1 FROM device_published_secret_use u WHERE u.device_id = d.id AND u.spec -> 'ca' ->> 'id' = @ca_certificate_id::text)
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
-- Destroy request blocks it: one that is not cancelled and was recorded after the row's lock_cleared_at (any such
-- request while the device has no row). This is the one place that decides it; the compiler passes the devices of a
-- compile, the worker one device. key_epoch is the row's, else 1; address is the row's address with the pool's prefix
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
      AND r.requested_at > COALESCE(p.lock_cleared_at, '-infinity'::timestamptz))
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
