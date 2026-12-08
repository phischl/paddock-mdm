-- A device that shares its hardware UUID with another device and has not named its inventory host is reported once per
-- episode (plan M5a amendments 2026-12-08 g and h). Forward-only: there is no Down migration.
-- +goose Up
ALTER TABLE device
  ADD COLUMN hardware_uuid_shared_since timestamptz,
  ADD COLUMN hardware_uuid_shared_reported_at timestamptz,
  ADD CONSTRAINT device_hardware_uuid_shared_consistent
    CHECK (hardware_uuid_shared_reported_at IS NULL OR hardware_uuid_shared_since IS NOT NULL);

-- Holders (G-2) in group order, so the watch counts each group from the index without reading or sorting the table
-- (plan M5a amendment h). INCLUDE carries the columns the window and the member list read.
CREATE INDEX device_hardware_uuid_holder_idx ON device (lower(hardware_uuid)) INCLUDE (hardware_uuid, id)
  WHERE state IN ('active', 'quarantined') AND hardware_uuid <> '';
-- Devices with an open episode; almost always none.
CREATE INDEX device_hardware_uuid_shared_idx ON device (id) WHERE hardware_uuid_shared_since IS NOT NULL;

-- +goose StatementBegin
-- Every device that is affected (G-2) or still carries an episode, across organizations, except in organizations that
-- are deleting or deleted; the platform pool only. It returns no size of any group (plan M5a amendments g and h).
CREATE FUNCTION paddock_inventory_shared_uuids()
  RETURNS TABLE (device_id uuid, organization_id uuid, affected boolean,
                 shared_since timestamptz, reported_at timestamptz)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp SET jit = off AS $$
  WITH member AS MATERIALIZED (
    SELECT c.id
    FROM (SELECT h.id, count(*) OVER (PARTITION BY lower(h.hardware_uuid)) AS n
          FROM public.device h
          WHERE h.state IN ('active', 'quarantined') AND h.hardware_uuid <> '') c
    WHERE c.n >= 2),
  candidate AS (
    SELECT d.id, d.organization_id, d.hardware_uuid_shared_since, d.hardware_uuid_shared_reported_at,
           m.id IS NOT NULL
             AND NOT EXISTS (SELECT 1 FROM public.device_fleet_binding b
                             WHERE b.device_id = d.id AND b.host_id IS NOT NULL) AS affected
    FROM public.device d
    LEFT JOIN member m ON m.id = d.id
    WHERE d.id = ANY (ARRAY(SELECT m2.id FROM member m2
                            UNION
                            SELECT e.id FROM public.device e WHERE e.hardware_uuid_shared_since IS NOT NULL)))
  SELECT c.id, c.organization_id, c.affected, c.hardware_uuid_shared_since, c.hardware_uuid_shared_reported_at
  FROM candidate c
  JOIN public.organization o ON o.id = c.organization_id
  WHERE o.status NOT IN ('deleting', 'deleted')
    AND (c.affected OR c.hardware_uuid_shared_since IS NOT NULL) $$;
REVOKE ALL ON FUNCTION paddock_inventory_shared_uuids() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION paddock_inventory_shared_uuids() TO paddock_platform;
-- +goose StatementEnd
