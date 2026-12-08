-- A device that shares its hardware UUID with another device and has not named its inventory host is reported once per
-- episode (plan M5a amendment 2026-12-08 g). Forward-only: there is no Down migration.
-- +goose Up
ALTER TABLE device
  ADD COLUMN hardware_uuid_shared_since timestamptz,
  ADD COLUMN hardware_uuid_shared_reported_at timestamptz,
  ADD CONSTRAINT device_hardware_uuid_shared_consistent
    CHECK (hardware_uuid_shared_reported_at IS NULL OR hardware_uuid_shared_since IS NOT NULL);

-- +goose StatementBegin
-- Every device that is affected (a holder of a shared hardware UUID that has not named its inventory host) or still
-- carries an episode, across organizations; the platform pool only. It returns no size of any group.
CREATE FUNCTION paddock_inventory_shared_uuids()
  RETURNS TABLE (device_id uuid, organization_id uuid, affected boolean,
                 shared_since timestamptz, reported_at timestamptz)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
  WITH holder AS (
    SELECT d.id, d.organization_id, lower(d.hardware_uuid) AS hw,
           EXISTS (SELECT 1 FROM public.device_fleet_binding b WHERE b.device_id = d.id AND b.host_id IS NOT NULL) AS named
    FROM public.device d
    WHERE d.state IN ('active', 'quarantined') AND coalesce(d.hardware_uuid, '') <> ''),
  counted AS (
    SELECT h.*, (count(*) OVER (PARTITION BY h.hw))::int AS n FROM holder h),
  affected AS (
    SELECT c.id, c.organization_id
    FROM counted c JOIN public.organization o ON o.id = c.organization_id
    WHERE c.n >= 2 AND NOT c.named AND o.status NOT IN ('deleting', 'deleted'))
  SELECT d.id, d.organization_id, a.id IS NOT NULL,
         d.hardware_uuid_shared_since, d.hardware_uuid_shared_reported_at
  FROM public.device d LEFT JOIN affected a ON a.id = d.id
  WHERE a.id IS NOT NULL OR d.hardware_uuid_shared_since IS NOT NULL $$;
REVOKE ALL ON FUNCTION paddock_inventory_shared_uuids() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION paddock_inventory_shared_uuids() TO paddock_platform;
-- +goose StatementEnd
