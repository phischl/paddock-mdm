-- The worker issues an organization deletion's uninstalls page by page; the request only makes the deletion pending
-- (plan M17 amendment x, ADR 0052 amendment x, ticket PDK-1101). deletion_uninstalls_issued_at marks the end of the
-- issue phase and starts the grace period; deletion_issue_cursor is the last device a page reached, so a restart
-- continues at the next page. As in 00134 and 00135 the worker gets no table grant, only a SECURITY DEFINER function.
-- Forward-only: there is no Down migration.
-- +goose Up

ALTER TABLE organization
  ADD COLUMN deletion_uninstalls_issued_at timestamptz,
  ADD COLUMN deletion_issue_cursor uuid,
  ADD CONSTRAINT organization_deletion_issue_consistent CHECK (
    (deletion_uninstalls_issued_at IS NULL OR deletion_uninstalls_issued IS NOT NULL) AND
    (delete_after IS NOT NULL OR (deletion_uninstalls_issued_at IS NULL AND deletion_issue_cursor IS NULL)));

-- Requests that alpha.11 completed keep their date; a request whose old in-request issue never finished resumes in
-- the worker from the first device (devices that already got the offboarding uninstall are skipped and counted).
UPDATE organization SET deletion_uninstalls_issued_at = deletion_requested_at
  WHERE deletion_uninstalls_issued IS NOT NULL AND deletion_requested_at IS NOT NULL;
UPDATE organization SET deletion_uninstalls_issued = 0, deletion_uninstalls_skipped = 0
  WHERE delete_after IS NOT NULL AND deletion_uninstalls_issued IS NULL;

-- One page of the issue phase (amendment x-3.3), in the caller's transaction: it locks the organization row first, the
-- lock order of the cancel (LockOrganization, then the devices), so the two serialize and cannot deadlock; a page that
-- finds no issue phase (cancelled or completed first) changes nothing. The organization is the parameter p_org and must
-- be the transaction's paddock.org_id (no missing_ok: no context fails closed) and the row carrying the deletion
-- request; every statement filters by it, because paddock_owner bypasses RLS. The leave's params and expiry are built
-- here, never taken from the caller (least privilege, as 00134). The walk is the organization's range of
-- device_organization_id_id_key, and the two planner settings keep it so in every statistics state (plan M17
-- amendment aa).
-- +goose StatementBegin
CREATE FUNCTION paddock_offboard_issue_uninstalls(p_org uuid, max_devices int)
  RETURNS TABLE (issued int, skipped int, more boolean)
  LANGUAGE plpgsql VOLATILE SECURITY DEFINER
  SET search_path = pg_catalog, public, pg_temp
  SET enable_sort = off
  SET enable_incremental_sort = off
AS $$
DECLARE
  v_org        public.organization%ROWTYPE;
  v_locked     uuid[];
  v_issued_at  timestamptz := date_trunc('second', now());
  v_issued     int;
  v_cur        refcursor;
  v_did        uuid;
  v_cid        uuid;
BEGIN
  IF max_devices IS NULL OR max_devices < 1 OR max_devices > 10000 THEN
    RAISE EXCEPTION 'paddock_offboard_issue_uninstalls: max_devices % is outside 1..10000', max_devices
      USING ERRCODE = 'invalid_parameter_value';
  END IF;
  IF p_org IS DISTINCT FROM current_setting('paddock.org_id')::uuid THEN
    RAISE EXCEPTION 'paddock_offboard_issue_uninstalls: organization % is not the context organization', p_org
      USING ERRCODE = 'insufficient_privilege';
  END IF;

  SELECT * INTO v_org FROM public.organization o WHERE o.id = p_org FOR NO KEY UPDATE;
  IF NOT FOUND OR v_org.status NOT IN ('active', 'provisioning_failed') OR v_org.delete_after IS NULL
     OR v_org.deletion_uninstalls_issued_at IS NOT NULL THEN
    RETURN QUERY SELECT 0, 0, false;
    RETURN;
  END IF;

  v_locked := ARRAY(
    SELECT d.id FROM public.device d
    WHERE (d.organization_id, d.id) > (p_org, coalesce(v_org.deletion_issue_cursor, '00000000-0000-0000-0000-000000000000'::uuid))
      AND d.organization_id <= p_org AND d.state = 'active'
    ORDER BY d.organization_id, d.id LIMIT max_devices FOR NO KEY UPDATE);

  v_issued := 0;
  OPEN v_cur FOR
    SELECT d.id FROM public.device d
    WHERE d.organization_id = p_org AND d.id = ANY(v_locked) AND d.state = 'active'
      AND NOT (d.uninstall_requested_at IS NOT NULL AND d.uninstalled_at IS NULL)
      AND NOT EXISTS (
        SELECT 1 FROM public.revocation_request r
        WHERE r.organization_id = p_org AND r.device_id = d.id AND r.action IN ('lock', 'destroy')
          AND r.status IN ('requested', 'approved', 'issued', 'delivered'))
    ORDER BY d.id
    FOR NO KEY UPDATE OF d;
  LOOP
    FETCH v_cur INTO v_did;
    EXIT WHEN NOT FOUND;
    INSERT INTO public.device_command (id, organization_id, device_id, type, params, status, issued_at, expires_at)
    VALUES (uuidv7(), p_org, v_did, 'uninstall', '{"mode":"leave"}'::jsonb, 'pending', v_issued_at,
            v_issued_at + (v_org.delete_after - v_org.deletion_requested_at) + interval '365 days')
    RETURNING id INTO v_cid;
    UPDATE public.device SET uninstall_requested_at = now(), uninstall_mode = 'leave', uninstall_command_id = v_cid,
      uninstalled_at = NULL, uninstall_reason = 'organization_offboarding'
    WHERE CURRENT OF v_cur;
    v_issued := v_issued + 1;
  END LOOP;
  CLOSE v_cur;

  UPDATE public.organization o
  SET deletion_issue_cursor = coalesce(v_locked[cardinality(v_locked)], o.deletion_issue_cursor),
      deletion_uninstalls_issued = o.deletion_uninstalls_issued + v_issued,
      deletion_uninstalls_skipped = o.deletion_uninstalls_skipped + (cardinality(v_locked) - v_issued)
  WHERE o.id = p_org;

  RETURN QUERY SELECT v_issued, cardinality(v_locked) - v_issued, cardinality(v_locked) = max_devices;
END $$;
-- +goose StatementEnd
ALTER FUNCTION paddock_offboard_issue_uninstalls(uuid, int) OWNER TO paddock_owner;
REVOKE ALL ON FUNCTION paddock_offboard_issue_uninstalls(uuid, int) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION paddock_offboard_issue_uninstalls(uuid, int) TO paddock_worker;

-- +goose Down
