-- Narrow key tables for the ten parents that children reference by (organization_id, id) (ADR 0055 amendment
-- 2026-11-16 (4) decisions 14 and 15, amendment 2026-12-08 (5) decisions 18 and 19; PDK-1095). PostgreSQL's
-- foreign-key check looks the parent up by (organization_id, id); while a large organization is missing from the
-- statistics, it may take any index led by organization_id and read the whole organization per checked row. A key
-- table has only (organization_id, id) and (id), so every plan of the check reads one row.
-- Runs without a transaction and every step can be re-run: a migration aborted part-way is completed by the next run.
-- The triggers come before the backfill, so rows inserted while the backfill runs get their keys from the trigger.
-- Forward-only: there is no Down migration.
-- +goose NO TRANSACTION
-- +goose Up

CREATE TABLE IF NOT EXISTS device_org_key (
  organization_id uuid NOT NULL,
  id              uuid NOT NULL,
  PRIMARY KEY (organization_id, id),
  UNIQUE (id)
);
ALTER TABLE device_org_key ENABLE ROW LEVEL SECURITY;
ALTER TABLE device_org_key FORCE ROW LEVEL SECURITY;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'device_org_key' AND policyname = 'escrow_reader') THEN
    CREATE POLICY escrow_reader ON device_org_key FOR SELECT TO paddock_escrow_reader
      USING (organization_id = (current_setting('paddock.org_id'::text))::uuid);
  END IF;
END $$;
-- +goose StatementEnd
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'device_org_key' AND policyname = 'notifier') THEN
    CREATE POLICY notifier ON device_org_key FOR SELECT TO paddock_notifier
      USING (organization_id = (current_setting('paddock.org_id'::text))::uuid);
  END IF;
END $$;
-- +goose StatementEnd
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'device_org_key' AND policyname = 'revocation') THEN
    CREATE POLICY revocation ON device_org_key FOR SELECT TO paddock_revocation
      USING (organization_id = (current_setting('paddock.org_id'::text))::uuid);
  END IF;
END $$;
-- +goose StatementEnd
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'device_org_key' AND policyname = 'tenant') THEN
    CREATE POLICY tenant ON device_org_key FOR ALL TO paddock_api, paddock_compiler, paddock_worker
      USING (organization_id = (current_setting('paddock.org_id'::text))::uuid)
      WITH CHECK (organization_id = (current_setting('paddock.org_id'::text))::uuid);
  END IF;
END $$;
-- +goose StatementEnd
GRANT SELECT ON device_org_key TO paddock_api;
GRANT SELECT ON device_org_key TO paddock_compiler;
GRANT SELECT ON device_org_key TO paddock_escrow_reader;
GRANT SELECT ON device_org_key TO paddock_notifier;
GRANT SELECT ON device_org_key TO paddock_revocation;
GRANT SELECT, INSERT ON device_org_key TO paddock_worker;
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION device_org_key_insert() RETURNS trigger
  LANGUAGE plpgsql SECURITY INVOKER SET search_path = public, pg_temp AS $$
BEGIN
  INSERT INTO device_org_key VALUES (NEW.organization_id, NEW.id) ON CONFLICT DO NOTHING;
  RETURN NULL;
END $$;
-- +goose StatementEnd
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION device_org_key_delete() RETURNS trigger
  LANGUAGE plpgsql SECURITY INVOKER SET search_path = public, pg_temp AS $$
BEGIN
  DELETE FROM device_org_key k USING gone g WHERE k.organization_id = g.organization_id AND k.id = g.id;
  RETURN NULL;
END $$;
-- +goose StatementEnd
CREATE OR REPLACE TRIGGER device_org_key_insert AFTER INSERT ON device FOR EACH ROW EXECUTE FUNCTION device_org_key_insert();
CREATE OR REPLACE TRIGGER device_org_key_delete AFTER DELETE ON device REFERENCING OLD TABLE AS gone
  FOR EACH STATEMENT EXECUTE FUNCTION device_org_key_delete();

CREATE TABLE IF NOT EXISTS device_group_org_key (
  organization_id uuid NOT NULL,
  id              uuid NOT NULL,
  PRIMARY KEY (organization_id, id),
  UNIQUE (id)
);
ALTER TABLE device_group_org_key ENABLE ROW LEVEL SECURITY;
ALTER TABLE device_group_org_key FORCE ROW LEVEL SECURITY;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'device_group_org_key' AND policyname = 'tenant') THEN
    CREATE POLICY tenant ON device_group_org_key FOR ALL TO paddock_api
      USING (organization_id = (current_setting('paddock.org_id'::text))::uuid)
      WITH CHECK (organization_id = (current_setting('paddock.org_id'::text))::uuid);
  END IF;
END $$;
-- +goose StatementEnd
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'device_group_org_key' AND policyname = 'tenant_worker_compiler') THEN
    CREATE POLICY tenant_worker_compiler ON device_group_org_key FOR ALL TO paddock_compiler, paddock_worker
      USING (organization_id = (current_setting('paddock.org_id'::text))::uuid);
  END IF;
END $$;
-- +goose StatementEnd
GRANT SELECT, INSERT, DELETE ON device_group_org_key TO paddock_api;
GRANT SELECT ON device_group_org_key TO paddock_compiler;
GRANT SELECT ON device_group_org_key TO paddock_worker;
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION device_group_org_key_insert() RETURNS trigger
  LANGUAGE plpgsql SECURITY INVOKER SET search_path = public, pg_temp AS $$
BEGIN
  INSERT INTO device_group_org_key VALUES (NEW.organization_id, NEW.id) ON CONFLICT DO NOTHING;
  RETURN NULL;
END $$;
-- +goose StatementEnd
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION device_group_org_key_delete() RETURNS trigger
  LANGUAGE plpgsql SECURITY INVOKER SET search_path = public, pg_temp AS $$
BEGIN
  DELETE FROM device_group_org_key k USING gone g WHERE k.organization_id = g.organization_id AND k.id = g.id;
  RETURN NULL;
END $$;
-- +goose StatementEnd
CREATE OR REPLACE TRIGGER device_group_org_key_insert AFTER INSERT ON device_group FOR EACH ROW EXECUTE FUNCTION device_group_org_key_insert();
CREATE OR REPLACE TRIGGER device_group_org_key_delete AFTER DELETE ON device_group REFERENCING OLD TABLE AS gone
  FOR EACH STATEMENT EXECUTE FUNCTION device_group_org_key_delete();

CREATE TABLE IF NOT EXISTS app_user_org_key (
  organization_id uuid NOT NULL,
  id              uuid NOT NULL,
  PRIMARY KEY (organization_id, id),
  UNIQUE (id)
);
ALTER TABLE app_user_org_key ENABLE ROW LEVEL SECURITY;
ALTER TABLE app_user_org_key FORCE ROW LEVEL SECURITY;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'app_user_org_key' AND policyname = 'notifier') THEN
    CREATE POLICY notifier ON app_user_org_key FOR SELECT TO paddock_notifier
      USING (organization_id = (current_setting('paddock.org_id'::text))::uuid);
  END IF;
END $$;
-- +goose StatementEnd
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'app_user_org_key' AND policyname = 'tenant') THEN
    CREATE POLICY tenant ON app_user_org_key FOR ALL TO paddock_api, paddock_compiler, paddock_worker
      USING (organization_id = (current_setting('paddock.org_id'::text))::uuid)
      WITH CHECK (organization_id = (current_setting('paddock.org_id'::text))::uuid);
  END IF;
END $$;
-- +goose StatementEnd
GRANT SELECT, INSERT, DELETE ON app_user_org_key TO paddock_api;
GRANT SELECT ON app_user_org_key TO paddock_compiler;
GRANT SELECT ON app_user_org_key TO paddock_notifier;
GRANT SELECT, INSERT, DELETE ON app_user_org_key TO paddock_worker;
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION app_user_org_key_insert() RETURNS trigger
  LANGUAGE plpgsql SECURITY INVOKER SET search_path = public, pg_temp AS $$
BEGIN
  INSERT INTO app_user_org_key VALUES (NEW.organization_id, NEW.id) ON CONFLICT DO NOTHING;
  RETURN NULL;
END $$;
-- +goose StatementEnd
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION app_user_org_key_delete() RETURNS trigger
  LANGUAGE plpgsql SECURITY INVOKER SET search_path = public, pg_temp AS $$
BEGIN
  DELETE FROM app_user_org_key k USING gone g WHERE k.organization_id = g.organization_id AND k.id = g.id;
  RETURN NULL;
END $$;
-- +goose StatementEnd
CREATE OR REPLACE TRIGGER app_user_org_key_insert AFTER INSERT ON app_user FOR EACH ROW EXECUTE FUNCTION app_user_org_key_insert();
CREATE OR REPLACE TRIGGER app_user_org_key_delete AFTER DELETE ON app_user REFERENCING OLD TABLE AS gone
  FOR EACH STATEMENT EXECUTE FUNCTION app_user_org_key_delete();

CREATE TABLE IF NOT EXISTS software_catalog_entry_org_key (
  organization_id uuid NOT NULL,
  id              uuid NOT NULL,
  PRIMARY KEY (organization_id, id),
  UNIQUE (id)
);
ALTER TABLE software_catalog_entry_org_key ENABLE ROW LEVEL SECURITY;
ALTER TABLE software_catalog_entry_org_key FORCE ROW LEVEL SECURITY;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'software_catalog_entry_org_key' AND policyname = 'tenant') THEN
    CREATE POLICY tenant ON software_catalog_entry_org_key FOR ALL TO paddock_api, paddock_compiler
      USING (organization_id = (current_setting('paddock.org_id'::text))::uuid)
      WITH CHECK (organization_id = (current_setting('paddock.org_id'::text))::uuid);
  END IF;
END $$;
-- +goose StatementEnd
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'software_catalog_entry_org_key' AND policyname = 'tenant_worker') THEN
    CREATE POLICY tenant_worker ON software_catalog_entry_org_key FOR SELECT TO paddock_worker
      USING (organization_id = (current_setting('paddock.org_id'::text))::uuid);
  END IF;
END $$;
-- +goose StatementEnd
GRANT SELECT, INSERT, DELETE ON software_catalog_entry_org_key TO paddock_api;
GRANT SELECT ON software_catalog_entry_org_key TO paddock_compiler;
-- paddock_worker holds SELECT on columns of software_catalog_entry that include organization_id and id.
GRANT SELECT (organization_id, id) ON software_catalog_entry_org_key TO paddock_worker;
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION software_catalog_entry_org_key_insert() RETURNS trigger
  LANGUAGE plpgsql SECURITY INVOKER SET search_path = public, pg_temp AS $$
BEGIN
  INSERT INTO software_catalog_entry_org_key VALUES (NEW.organization_id, NEW.id) ON CONFLICT DO NOTHING;
  RETURN NULL;
END $$;
-- +goose StatementEnd
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION software_catalog_entry_org_key_delete() RETURNS trigger
  LANGUAGE plpgsql SECURITY INVOKER SET search_path = public, pg_temp AS $$
BEGIN
  DELETE FROM software_catalog_entry_org_key k USING gone g WHERE k.organization_id = g.organization_id AND k.id = g.id;
  RETURN NULL;
END $$;
-- +goose StatementEnd
CREATE OR REPLACE TRIGGER software_catalog_entry_org_key_insert AFTER INSERT ON software_catalog_entry FOR EACH ROW EXECUTE FUNCTION software_catalog_entry_org_key_insert();
CREATE OR REPLACE TRIGGER software_catalog_entry_org_key_delete AFTER DELETE ON software_catalog_entry REFERENCING OLD TABLE AS gone
  FOR EACH STATEMENT EXECUTE FUNCTION software_catalog_entry_org_key_delete();

CREATE TABLE IF NOT EXISTS notification_destination_org_key (
  organization_id uuid NOT NULL,
  id              uuid NOT NULL,
  PRIMARY KEY (organization_id, id),
  UNIQUE (id)
);
ALTER TABLE notification_destination_org_key ENABLE ROW LEVEL SECURITY;
ALTER TABLE notification_destination_org_key FORCE ROW LEVEL SECURITY;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'notification_destination_org_key' AND policyname = 'platform') THEN
    CREATE POLICY platform ON notification_destination_org_key FOR ALL TO paddock_platform
      USING (organization_id = '00000000-0000-0000-0000-000000000000'::uuid)
      WITH CHECK (organization_id = '00000000-0000-0000-0000-000000000000'::uuid);
  END IF;
END $$;
-- +goose StatementEnd
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'notification_destination_org_key' AND policyname = 'tenant') THEN
    CREATE POLICY tenant ON notification_destination_org_key FOR ALL TO paddock_api, paddock_notifier
      USING (organization_id = (current_setting('paddock.org_id'::text))::uuid)
      WITH CHECK (organization_id = (current_setting('paddock.org_id'::text))::uuid);
  END IF;
END $$;
-- +goose StatementEnd
GRANT SELECT, INSERT, DELETE ON notification_destination_org_key TO paddock_api;
GRANT SELECT ON notification_destination_org_key TO paddock_notifier;
GRANT SELECT, INSERT, DELETE ON notification_destination_org_key TO paddock_platform;
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION notification_destination_org_key_insert() RETURNS trigger
  LANGUAGE plpgsql SECURITY INVOKER SET search_path = public, pg_temp AS $$
BEGIN
  INSERT INTO notification_destination_org_key VALUES (NEW.organization_id, NEW.id) ON CONFLICT DO NOTHING;
  RETURN NULL;
END $$;
-- +goose StatementEnd
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION notification_destination_org_key_delete() RETURNS trigger
  LANGUAGE plpgsql SECURITY INVOKER SET search_path = public, pg_temp AS $$
BEGIN
  DELETE FROM notification_destination_org_key k USING gone g WHERE k.organization_id = g.organization_id AND k.id = g.id;
  RETURN NULL;
END $$;
-- +goose StatementEnd
CREATE OR REPLACE TRIGGER notification_destination_org_key_insert AFTER INSERT ON notification_destination FOR EACH ROW EXECUTE FUNCTION notification_destination_org_key_insert();
CREATE OR REPLACE TRIGGER notification_destination_org_key_delete AFTER DELETE ON notification_destination REFERENCING OLD TABLE AS gone
  FOR EACH STATEMENT EXECUTE FUNCTION notification_destination_org_key_delete();

CREATE TABLE IF NOT EXISTS user_group_org_key (
  organization_id uuid NOT NULL,
  id              uuid NOT NULL,
  PRIMARY KEY (organization_id, id),
  UNIQUE (id)
);
ALTER TABLE user_group_org_key ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_group_org_key FORCE ROW LEVEL SECURITY;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'user_group_org_key' AND policyname = 'tenant') THEN
    CREATE POLICY tenant ON user_group_org_key FOR ALL TO paddock_api, paddock_compiler, paddock_worker
      USING (organization_id = (current_setting('paddock.org_id'::text))::uuid)
      WITH CHECK (organization_id = (current_setting('paddock.org_id'::text))::uuid);
  END IF;
END $$;
-- +goose StatementEnd
GRANT SELECT, INSERT, DELETE ON user_group_org_key TO paddock_api;
GRANT SELECT ON user_group_org_key TO paddock_compiler;
GRANT SELECT ON user_group_org_key TO paddock_worker;
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION user_group_org_key_insert() RETURNS trigger
  LANGUAGE plpgsql SECURITY INVOKER SET search_path = public, pg_temp AS $$
BEGIN
  INSERT INTO user_group_org_key VALUES (NEW.organization_id, NEW.id) ON CONFLICT DO NOTHING;
  RETURN NULL;
END $$;
-- +goose StatementEnd
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION user_group_org_key_delete() RETURNS trigger
  LANGUAGE plpgsql SECURITY INVOKER SET search_path = public, pg_temp AS $$
BEGIN
  DELETE FROM user_group_org_key k USING gone g WHERE k.organization_id = g.organization_id AND k.id = g.id;
  RETURN NULL;
END $$;
-- +goose StatementEnd
CREATE OR REPLACE TRIGGER user_group_org_key_insert AFTER INSERT ON user_group FOR EACH ROW EXECUTE FUNCTION user_group_org_key_insert();
CREATE OR REPLACE TRIGGER user_group_org_key_delete AFTER DELETE ON user_group REFERENCING OLD TABLE AS gone
  FOR EACH STATEMENT EXECUTE FUNCTION user_group_org_key_delete();

CREATE TABLE IF NOT EXISTS permission_profile_org_key (
  organization_id uuid NOT NULL,
  id              uuid NOT NULL,
  PRIMARY KEY (organization_id, id),
  UNIQUE (id)
);
ALTER TABLE permission_profile_org_key ENABLE ROW LEVEL SECURITY;
ALTER TABLE permission_profile_org_key FORCE ROW LEVEL SECURITY;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'permission_profile_org_key' AND policyname = 'tenant') THEN
    CREATE POLICY tenant ON permission_profile_org_key FOR ALL TO paddock_api, paddock_compiler, paddock_worker
      USING (organization_id = (current_setting('paddock.org_id'::text))::uuid)
      WITH CHECK (organization_id = (current_setting('paddock.org_id'::text))::uuid);
  END IF;
END $$;
-- +goose StatementEnd
GRANT SELECT, INSERT, DELETE ON permission_profile_org_key TO paddock_api;
GRANT SELECT ON permission_profile_org_key TO paddock_compiler;
GRANT SELECT ON permission_profile_org_key TO paddock_worker;
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION permission_profile_org_key_insert() RETURNS trigger
  LANGUAGE plpgsql SECURITY INVOKER SET search_path = public, pg_temp AS $$
BEGIN
  INSERT INTO permission_profile_org_key VALUES (NEW.organization_id, NEW.id) ON CONFLICT DO NOTHING;
  RETURN NULL;
END $$;
-- +goose StatementEnd
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION permission_profile_org_key_delete() RETURNS trigger
  LANGUAGE plpgsql SECURITY INVOKER SET search_path = public, pg_temp AS $$
BEGIN
  DELETE FROM permission_profile_org_key k USING gone g WHERE k.organization_id = g.organization_id AND k.id = g.id;
  RETURN NULL;
END $$;
-- +goose StatementEnd
CREATE OR REPLACE TRIGGER permission_profile_org_key_insert AFTER INSERT ON permission_profile FOR EACH ROW EXECUTE FUNCTION permission_profile_org_key_insert();
CREATE OR REPLACE TRIGGER permission_profile_org_key_delete AFTER DELETE ON permission_profile REFERENCING OLD TABLE AS gone
  FOR EACH STATEMENT EXECUTE FUNCTION permission_profile_org_key_delete();

CREATE TABLE IF NOT EXISTS config_rollout_org_key (
  organization_id uuid NOT NULL,
  id              uuid NOT NULL,
  PRIMARY KEY (organization_id, id),
  UNIQUE (id)
);
ALTER TABLE config_rollout_org_key ENABLE ROW LEVEL SECURITY;
ALTER TABLE config_rollout_org_key FORCE ROW LEVEL SECURITY;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'config_rollout_org_key' AND policyname = 'tenant') THEN
    CREATE POLICY tenant ON config_rollout_org_key FOR ALL TO paddock_api, paddock_compiler, paddock_worker
      USING (organization_id = (current_setting('paddock.org_id'::text))::uuid)
      WITH CHECK (organization_id = (current_setting('paddock.org_id'::text))::uuid);
  END IF;
END $$;
-- +goose StatementEnd
GRANT SELECT, INSERT ON config_rollout_org_key TO paddock_api;
GRANT SELECT ON config_rollout_org_key TO paddock_compiler;
GRANT SELECT ON config_rollout_org_key TO paddock_worker;
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION config_rollout_org_key_insert() RETURNS trigger
  LANGUAGE plpgsql SECURITY INVOKER SET search_path = public, pg_temp AS $$
BEGIN
  INSERT INTO config_rollout_org_key VALUES (NEW.organization_id, NEW.id) ON CONFLICT DO NOTHING;
  RETURN NULL;
END $$;
-- +goose StatementEnd
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION config_rollout_org_key_delete() RETURNS trigger
  LANGUAGE plpgsql SECURITY INVOKER SET search_path = public, pg_temp AS $$
BEGIN
  DELETE FROM config_rollout_org_key k USING gone g WHERE k.organization_id = g.organization_id AND k.id = g.id;
  RETURN NULL;
END $$;
-- +goose StatementEnd
CREATE OR REPLACE TRIGGER config_rollout_org_key_insert AFTER INSERT ON config_rollout FOR EACH ROW EXECUTE FUNCTION config_rollout_org_key_insert();
CREATE OR REPLACE TRIGGER config_rollout_org_key_delete AFTER DELETE ON config_rollout REFERENCING OLD TABLE AS gone
  FOR EACH STATEMENT EXECUTE FUNCTION config_rollout_org_key_delete();

CREATE TABLE IF NOT EXISTS software_source_org_key (
  organization_id uuid NOT NULL,
  id              uuid NOT NULL,
  PRIMARY KEY (organization_id, id),
  UNIQUE (id)
);
ALTER TABLE software_source_org_key ENABLE ROW LEVEL SECURITY;
ALTER TABLE software_source_org_key FORCE ROW LEVEL SECURITY;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'software_source_org_key' AND policyname = 'tenant') THEN
    CREATE POLICY tenant ON software_source_org_key FOR ALL TO paddock_api, paddock_compiler
      USING (organization_id = (current_setting('paddock.org_id'::text))::uuid)
      WITH CHECK (organization_id = (current_setting('paddock.org_id'::text))::uuid);
  END IF;
END $$;
-- +goose StatementEnd
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'software_source_org_key' AND policyname = 'worker_paddock_source') THEN
    CREATE POLICY worker_paddock_source ON software_source_org_key FOR ALL TO paddock_worker
      USING (organization_id = current_setting('paddock.org_id')::uuid)
      WITH CHECK (organization_id = current_setting('paddock.org_id')::uuid);
  END IF;
END $$;
-- +goose StatementEnd
GRANT SELECT, INSERT, DELETE ON software_source_org_key TO paddock_api;
GRANT SELECT ON software_source_org_key TO paddock_compiler;
GRANT SELECT, INSERT ON software_source_org_key TO paddock_worker;
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION software_source_org_key_insert() RETURNS trigger
  LANGUAGE plpgsql SECURITY INVOKER SET search_path = public, pg_temp AS $$
BEGIN
  INSERT INTO software_source_org_key VALUES (NEW.organization_id, NEW.id) ON CONFLICT DO NOTHING;
  RETURN NULL;
END $$;
-- +goose StatementEnd
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION software_source_org_key_delete() RETURNS trigger
  LANGUAGE plpgsql SECURITY INVOKER SET search_path = public, pg_temp AS $$
BEGIN
  DELETE FROM software_source_org_key k USING gone g WHERE k.organization_id = g.organization_id AND k.id = g.id;
  RETURN NULL;
END $$;
-- +goose StatementEnd
CREATE OR REPLACE TRIGGER software_source_org_key_insert AFTER INSERT ON software_source FOR EACH ROW EXECUTE FUNCTION software_source_org_key_insert();
CREATE OR REPLACE TRIGGER software_source_org_key_delete AFTER DELETE ON software_source REFERENCING OLD TABLE AS gone
  FOR EACH STATEMENT EXECUTE FUNCTION software_source_org_key_delete();

CREATE TABLE IF NOT EXISTS notification_delivery_org_key (
  organization_id uuid NOT NULL,
  id              uuid NOT NULL,
  PRIMARY KEY (organization_id, id),
  UNIQUE (id)
);
ALTER TABLE notification_delivery_org_key ENABLE ROW LEVEL SECURITY;
ALTER TABLE notification_delivery_org_key FORCE ROW LEVEL SECURITY;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'notification_delivery_org_key' AND policyname = 'notifier') THEN
    CREATE POLICY notifier ON notification_delivery_org_key FOR ALL TO paddock_notifier
      USING (organization_id = (current_setting('paddock.org_id'::text))::uuid)
      WITH CHECK (organization_id = (current_setting('paddock.org_id'::text))::uuid);
  END IF;
END $$;
-- +goose StatementEnd
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'notification_delivery_org_key' AND policyname = 'platform') THEN
    CREATE POLICY platform ON notification_delivery_org_key FOR SELECT TO paddock_platform
      USING (organization_id = '00000000-0000-0000-0000-000000000000'::uuid);
  END IF;
END $$;
-- +goose StatementEnd
-- The parent's policy also checks columns the key table does not have; the key table keeps its
-- organization_id conjunct (ADR 0055 decision 19).
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'notification_delivery_org_key' AND policyname = 'platform_test') THEN
    CREATE POLICY platform_test ON notification_delivery_org_key FOR INSERT TO paddock_platform
      WITH CHECK (organization_id = '00000000-0000-0000-0000-000000000000'::uuid);
  END IF;
END $$;
-- +goose StatementEnd
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'notification_delivery_org_key' AND policyname = 'tenant') THEN
    CREATE POLICY tenant ON notification_delivery_org_key FOR SELECT TO paddock_api
      USING (organization_id = (current_setting('paddock.org_id'::text))::uuid);
  END IF;
END $$;
-- +goose StatementEnd
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'notification_delivery_org_key' AND policyname = 'tenant_test') THEN
    CREATE POLICY tenant_test ON notification_delivery_org_key FOR INSERT TO paddock_api
      WITH CHECK (organization_id = current_setting('paddock.org_id')::uuid);
  END IF;
END $$;
-- +goose StatementEnd
GRANT SELECT ON notification_delivery_org_key TO paddock_api;
GRANT SELECT, INSERT ON notification_delivery_org_key TO paddock_notifier;
GRANT SELECT ON notification_delivery_org_key TO paddock_platform;
-- paddock_api holds INSERT on columns of notification_delivery that include organization_id and id.
GRANT INSERT (organization_id, id) ON notification_delivery_org_key TO paddock_api;
-- paddock_platform holds INSERT on columns of notification_delivery that include organization_id and id.
GRANT INSERT (organization_id, id) ON notification_delivery_org_key TO paddock_platform;
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION notification_delivery_org_key_insert() RETURNS trigger
  LANGUAGE plpgsql SECURITY INVOKER SET search_path = public, pg_temp AS $$
BEGIN
  INSERT INTO notification_delivery_org_key VALUES (NEW.organization_id, NEW.id) ON CONFLICT DO NOTHING;
  RETURN NULL;
END $$;
-- +goose StatementEnd
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION notification_delivery_org_key_delete() RETURNS trigger
  LANGUAGE plpgsql SECURITY INVOKER SET search_path = public, pg_temp AS $$
BEGIN
  DELETE FROM notification_delivery_org_key k USING gone g WHERE k.organization_id = g.organization_id AND k.id = g.id;
  RETURN NULL;
END $$;
-- +goose StatementEnd
CREATE OR REPLACE TRIGGER notification_delivery_org_key_insert AFTER INSERT ON notification_delivery FOR EACH ROW EXECUTE FUNCTION notification_delivery_org_key_insert();
CREATE OR REPLACE TRIGGER notification_delivery_org_key_delete AFTER DELETE ON notification_delivery REFERENCING OLD TABLE AS gone
  FOR EACH STATEMENT EXECUTE FUNCTION notification_delivery_org_key_delete();

-- Backfill.
INSERT INTO device_org_key SELECT organization_id, id FROM device ON CONFLICT DO NOTHING;
INSERT INTO device_group_org_key SELECT organization_id, id FROM device_group ON CONFLICT DO NOTHING;
INSERT INTO app_user_org_key SELECT organization_id, id FROM app_user ON CONFLICT DO NOTHING;
INSERT INTO software_catalog_entry_org_key SELECT organization_id, id FROM software_catalog_entry ON CONFLICT DO NOTHING;
INSERT INTO notification_destination_org_key SELECT organization_id, id FROM notification_destination ON CONFLICT DO NOTHING;
INSERT INTO user_group_org_key SELECT organization_id, id FROM user_group ON CONFLICT DO NOTHING;
INSERT INTO permission_profile_org_key SELECT organization_id, id FROM permission_profile ON CONFLICT DO NOTHING;
INSERT INTO config_rollout_org_key SELECT organization_id, id FROM config_rollout ON CONFLICT DO NOTHING;
INSERT INTO software_source_org_key SELECT organization_id, id FROM software_source ON CONFLICT DO NOTHING;
INSERT INTO notification_delivery_org_key SELECT organization_id, id FROM notification_delivery ON CONFLICT DO NOTHING;

-- Every parent row has its key, and its organization cannot change.
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'device'::regclass AND conname = 'device_org_key_fk') THEN
    ALTER TABLE device ADD CONSTRAINT device_org_key_fk FOREIGN KEY (organization_id, id) REFERENCES device_org_key (organization_id, id)
      DEFERRABLE INITIALLY DEFERRED NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE device VALIDATE CONSTRAINT device_org_key_fk;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'device_group'::regclass AND conname = 'device_group_org_key_fk') THEN
    ALTER TABLE device_group ADD CONSTRAINT device_group_org_key_fk FOREIGN KEY (organization_id, id) REFERENCES device_group_org_key (organization_id, id)
      DEFERRABLE INITIALLY DEFERRED NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE device_group VALIDATE CONSTRAINT device_group_org_key_fk;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'app_user'::regclass AND conname = 'app_user_org_key_fk') THEN
    ALTER TABLE app_user ADD CONSTRAINT app_user_org_key_fk FOREIGN KEY (organization_id, id) REFERENCES app_user_org_key (organization_id, id)
      DEFERRABLE INITIALLY DEFERRED NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE app_user VALIDATE CONSTRAINT app_user_org_key_fk;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'software_catalog_entry'::regclass AND conname = 'software_catalog_entry_org_key_fk') THEN
    ALTER TABLE software_catalog_entry ADD CONSTRAINT software_catalog_entry_org_key_fk FOREIGN KEY (organization_id, id) REFERENCES software_catalog_entry_org_key (organization_id, id)
      DEFERRABLE INITIALLY DEFERRED NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE software_catalog_entry VALIDATE CONSTRAINT software_catalog_entry_org_key_fk;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'notification_destination'::regclass AND conname = 'notification_destination_org_key_fk') THEN
    ALTER TABLE notification_destination ADD CONSTRAINT notification_destination_org_key_fk FOREIGN KEY (organization_id, id) REFERENCES notification_destination_org_key (organization_id, id)
      DEFERRABLE INITIALLY DEFERRED NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE notification_destination VALIDATE CONSTRAINT notification_destination_org_key_fk;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'user_group'::regclass AND conname = 'user_group_org_key_fk') THEN
    ALTER TABLE user_group ADD CONSTRAINT user_group_org_key_fk FOREIGN KEY (organization_id, id) REFERENCES user_group_org_key (organization_id, id)
      DEFERRABLE INITIALLY DEFERRED NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE user_group VALIDATE CONSTRAINT user_group_org_key_fk;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'permission_profile'::regclass AND conname = 'permission_profile_org_key_fk') THEN
    ALTER TABLE permission_profile ADD CONSTRAINT permission_profile_org_key_fk FOREIGN KEY (organization_id, id) REFERENCES permission_profile_org_key (organization_id, id)
      DEFERRABLE INITIALLY DEFERRED NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE permission_profile VALIDATE CONSTRAINT permission_profile_org_key_fk;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'config_rollout'::regclass AND conname = 'config_rollout_org_key_fk') THEN
    ALTER TABLE config_rollout ADD CONSTRAINT config_rollout_org_key_fk FOREIGN KEY (organization_id, id) REFERENCES config_rollout_org_key (organization_id, id)
      DEFERRABLE INITIALLY DEFERRED NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE config_rollout VALIDATE CONSTRAINT config_rollout_org_key_fk;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'software_source'::regclass AND conname = 'software_source_org_key_fk') THEN
    ALTER TABLE software_source ADD CONSTRAINT software_source_org_key_fk FOREIGN KEY (organization_id, id) REFERENCES software_source_org_key (organization_id, id)
      DEFERRABLE INITIALLY DEFERRED NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE software_source VALIDATE CONSTRAINT software_source_org_key_fk;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'notification_delivery'::regclass AND conname = 'notification_delivery_org_key_fk') THEN
    ALTER TABLE notification_delivery ADD CONSTRAINT notification_delivery_org_key_fk FOREIGN KEY (organization_id, id) REFERENCES notification_delivery_org_key (organization_id, id)
      DEFERRABLE INITIALLY DEFERRED NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE notification_delivery VALIDATE CONSTRAINT notification_delivery_org_key_fk;

-- After each parent and all its children (paddock_offboard_delete_batch deletes in ascending delete_order).
INSERT INTO offboarding_table (table_name, delete_order) VALUES ('device_org_key', 740) ON CONFLICT (table_name) DO NOTHING;
INSERT INTO offboarding_table (table_name, delete_order) VALUES ('device_group_org_key', 750) ON CONFLICT (table_name) DO NOTHING;
INSERT INTO offboarding_table (table_name, delete_order) VALUES ('app_user_org_key', 760) ON CONFLICT (table_name) DO NOTHING;
INSERT INTO offboarding_table (table_name, delete_order) VALUES ('software_catalog_entry_org_key', 770) ON CONFLICT (table_name) DO NOTHING;
INSERT INTO offboarding_table (table_name, delete_order) VALUES ('notification_destination_org_key', 780) ON CONFLICT (table_name) DO NOTHING;
INSERT INTO offboarding_table (table_name, delete_order) VALUES ('user_group_org_key', 790) ON CONFLICT (table_name) DO NOTHING;
INSERT INTO offboarding_table (table_name, delete_order) VALUES ('permission_profile_org_key', 800) ON CONFLICT (table_name) DO NOTHING;
INSERT INTO offboarding_table (table_name, delete_order) VALUES ('config_rollout_org_key', 810) ON CONFLICT (table_name) DO NOTHING;
INSERT INTO offboarding_table (table_name, delete_order) VALUES ('software_source_org_key', 820) ON CONFLICT (table_name) DO NOTHING;
INSERT INTO offboarding_table (table_name, delete_order) VALUES ('notification_delivery_org_key', 830) ON CONFLICT (table_name) DO NOTHING;

-- The 58 foreign keys of ADR 0055 decision 18 move to the key tables with their columns, column order and actions. A
-- name that would exceed PostgreSQL's 63 bytes ends in _fk_k instead of _fkey_k.
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'agent_update_report'::regclass AND conname = 'agent_update_report_organization_id_device_id_fkey_k') THEN
    ALTER TABLE agent_update_report ADD CONSTRAINT agent_update_report_organization_id_device_id_fkey_k
      FOREIGN KEY (organization_id, device_id) REFERENCES device_org_key(organization_id, id) NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE agent_update_report VALIDATE CONSTRAINT agent_update_report_organization_id_device_id_fkey_k;
ALTER TABLE agent_update_report DROP CONSTRAINT IF EXISTS agent_update_report_organization_id_device_id_fkey;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'bundle'::regclass AND conname = 'bundle_organization_id_device_id_fkey_k') THEN
    ALTER TABLE bundle ADD CONSTRAINT bundle_organization_id_device_id_fkey_k
      FOREIGN KEY (organization_id, device_id) REFERENCES device_org_key(organization_id, id) NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE bundle VALIDATE CONSTRAINT bundle_organization_id_device_id_fkey_k;
ALTER TABLE bundle DROP CONSTRAINT IF EXISTS bundle_organization_id_device_id_fkey;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'compile_warning'::regclass AND conname = 'compile_warning_organization_id_device_id_fkey_k') THEN
    ALTER TABLE compile_warning ADD CONSTRAINT compile_warning_organization_id_device_id_fkey_k
      FOREIGN KEY (organization_id, device_id) REFERENCES device_org_key(organization_id, id) ON DELETE CASCADE NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE compile_warning VALIDATE CONSTRAINT compile_warning_organization_id_device_id_fkey_k;
ALTER TABLE compile_warning DROP CONSTRAINT IF EXISTS compile_warning_organization_id_device_id_fkey;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'device_alert'::regclass AND conname = 'device_alert_organization_id_device_id_fkey_k') THEN
    ALTER TABLE device_alert ADD CONSTRAINT device_alert_organization_id_device_id_fkey_k
      FOREIGN KEY (organization_id, device_id) REFERENCES device_org_key(organization_id, id) NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE device_alert VALIDATE CONSTRAINT device_alert_organization_id_device_id_fkey_k;
ALTER TABLE device_alert DROP CONSTRAINT IF EXISTS device_alert_organization_id_device_id_fkey;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'device_bundle_report'::regclass AND conname = 'device_bundle_report_organization_id_device_id_fkey_k') THEN
    ALTER TABLE device_bundle_report ADD CONSTRAINT device_bundle_report_organization_id_device_id_fkey_k
      FOREIGN KEY (organization_id, device_id) REFERENCES device_org_key(organization_id, id) NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE device_bundle_report VALIDATE CONSTRAINT device_bundle_report_organization_id_device_id_fkey_k;
ALTER TABLE device_bundle_report DROP CONSTRAINT IF EXISTS device_bundle_report_organization_id_device_id_fkey;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'device_command'::regclass AND conname = 'device_command_organization_id_device_id_fkey_k') THEN
    ALTER TABLE device_command ADD CONSTRAINT device_command_organization_id_device_id_fkey_k
      FOREIGN KEY (organization_id, device_id) REFERENCES device_org_key(organization_id, id) NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE device_command VALIDATE CONSTRAINT device_command_organization_id_device_id_fkey_k;
ALTER TABLE device_command DROP CONSTRAINT IF EXISTS device_command_organization_id_device_id_fkey;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'device_diagnostics'::regclass AND conname = 'device_diagnostics_organization_id_device_id_fkey_k') THEN
    ALTER TABLE device_diagnostics ADD CONSTRAINT device_diagnostics_organization_id_device_id_fkey_k
      FOREIGN KEY (organization_id, device_id) REFERENCES device_org_key(organization_id, id) NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE device_diagnostics VALIDATE CONSTRAINT device_diagnostics_organization_id_device_id_fkey_k;
ALTER TABLE device_diagnostics DROP CONSTRAINT IF EXISTS device_diagnostics_organization_id_device_id_fkey;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'device_disk_conversion'::regclass AND conname = 'device_disk_conversion_organization_id_device_id_fkey_k') THEN
    ALTER TABLE device_disk_conversion ADD CONSTRAINT device_disk_conversion_organization_id_device_id_fkey_k
      FOREIGN KEY (organization_id, device_id) REFERENCES device_org_key(organization_id, id) NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE device_disk_conversion VALIDATE CONSTRAINT device_disk_conversion_organization_id_device_id_fkey_k;
ALTER TABLE device_disk_conversion DROP CONSTRAINT IF EXISTS device_disk_conversion_organization_id_device_id_fkey;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'device_event_dropped'::regclass AND conname = 'device_event_dropped_organization_id_device_id_fkey_k') THEN
    ALTER TABLE device_event_dropped ADD CONSTRAINT device_event_dropped_organization_id_device_id_fkey_k
      FOREIGN KEY (organization_id, device_id) REFERENCES device_org_key(organization_id, id) NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE device_event_dropped VALIDATE CONSTRAINT device_event_dropped_organization_id_device_id_fkey_k;
ALTER TABLE device_event_dropped DROP CONSTRAINT IF EXISTS device_event_dropped_organization_id_device_id_fkey;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'device_event_gap'::regclass AND conname = 'device_event_gap_organization_id_device_id_fkey_k') THEN
    ALTER TABLE device_event_gap ADD CONSTRAINT device_event_gap_organization_id_device_id_fkey_k
      FOREIGN KEY (organization_id, device_id) REFERENCES device_org_key(organization_id, id) NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE device_event_gap VALIDATE CONSTRAINT device_event_gap_organization_id_device_id_fkey_k;
ALTER TABLE device_event_gap DROP CONSTRAINT IF EXISTS device_event_gap_organization_id_device_id_fkey;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'device_fleet_binding'::regclass AND conname = 'device_fleet_binding_organization_id_device_id_fkey_k') THEN
    ALTER TABLE device_fleet_binding ADD CONSTRAINT device_fleet_binding_organization_id_device_id_fkey_k
      FOREIGN KEY (organization_id, device_id) REFERENCES device_org_key(organization_id, id) NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE device_fleet_binding VALIDATE CONSTRAINT device_fleet_binding_organization_id_device_id_fkey_k;
ALTER TABLE device_fleet_binding DROP CONSTRAINT IF EXISTS device_fleet_binding_organization_id_device_id_fkey;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'device_group_member'::regclass AND conname = 'device_group_member_organization_id_device_id_fkey_k') THEN
    ALTER TABLE device_group_member ADD CONSTRAINT device_group_member_organization_id_device_id_fkey_k
      FOREIGN KEY (organization_id, device_id) REFERENCES device_org_key(organization_id, id) NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE device_group_member VALIDATE CONSTRAINT device_group_member_organization_id_device_id_fkey_k;
ALTER TABLE device_group_member DROP CONSTRAINT IF EXISTS device_group_member_organization_id_device_id_fkey;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'device_identity_key'::regclass AND conname = 'device_identity_key_organization_id_device_id_fkey_k') THEN
    ALTER TABLE device_identity_key ADD CONSTRAINT device_identity_key_organization_id_device_id_fkey_k
      FOREIGN KEY (organization_id, device_id) REFERENCES device_org_key(organization_id, id) NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE device_identity_key VALIDATE CONSTRAINT device_identity_key_organization_id_device_id_fkey_k;
ALTER TABLE device_identity_key DROP CONSTRAINT IF EXISTS device_identity_key_organization_id_device_id_fkey;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'device_inventory_left_host'::regclass AND conname = 'device_inventory_left_host_organization_id_device_id_fkey_k') THEN
    ALTER TABLE device_inventory_left_host ADD CONSTRAINT device_inventory_left_host_organization_id_device_id_fkey_k
      FOREIGN KEY (organization_id, device_id) REFERENCES device_org_key(organization_id, id) NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE device_inventory_left_host VALIDATE CONSTRAINT device_inventory_left_host_organization_id_device_id_fkey_k;
ALTER TABLE device_inventory_left_host DROP CONSTRAINT IF EXISTS device_inventory_left_host_organization_id_device_id_fkey;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'device_inventory_ref'::regclass AND conname = 'device_inventory_ref_organization_id_device_id_fkey_k') THEN
    ALTER TABLE device_inventory_ref ADD CONSTRAINT device_inventory_ref_organization_id_device_id_fkey_k
      FOREIGN KEY (organization_id, device_id) REFERENCES device_org_key(organization_id, id) NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE device_inventory_ref VALIDATE CONSTRAINT device_inventory_ref_organization_id_device_id_fkey_k;
ALTER TABLE device_inventory_ref DROP CONSTRAINT IF EXISTS device_inventory_ref_organization_id_device_id_fkey;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'device_login_assignment'::regclass AND conname = 'device_login_assignment_organization_id_device_id_fkey_k') THEN
    ALTER TABLE device_login_assignment ADD CONSTRAINT device_login_assignment_organization_id_device_id_fkey_k
      FOREIGN KEY (organization_id, device_id) REFERENCES device_org_key(organization_id, id) NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE device_login_assignment VALIDATE CONSTRAINT device_login_assignment_organization_id_device_id_fkey_k;
ALTER TABLE device_login_assignment DROP CONSTRAINT IF EXISTS device_login_assignment_organization_id_device_id_fkey;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'device_login_event'::regclass AND conname = 'device_login_event_organization_id_device_id_fkey_k') THEN
    ALTER TABLE device_login_event ADD CONSTRAINT device_login_event_organization_id_device_id_fkey_k
      FOREIGN KEY (organization_id, device_id) REFERENCES device_org_key(organization_id, id) NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE device_login_event VALIDATE CONSTRAINT device_login_event_organization_id_device_id_fkey_k;
ALTER TABLE device_login_event DROP CONSTRAINT IF EXISTS device_login_event_organization_id_device_id_fkey;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'device_owner'::regclass AND conname = 'device_owner_organization_id_device_id_fkey_k') THEN
    ALTER TABLE device_owner ADD CONSTRAINT device_owner_organization_id_device_id_fkey_k
      FOREIGN KEY (organization_id, device_id) REFERENCES device_org_key(organization_id, id) NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE device_owner VALIDATE CONSTRAINT device_owner_organization_id_device_id_fkey_k;
ALTER TABLE device_owner DROP CONSTRAINT IF EXISTS device_owner_organization_id_device_id_fkey;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'device_resource_status'::regclass AND conname = 'device_resource_status_organization_id_device_id_fkey_k') THEN
    ALTER TABLE device_resource_status ADD CONSTRAINT device_resource_status_organization_id_device_id_fkey_k
      FOREIGN KEY (organization_id, device_id) REFERENCES device_org_key(organization_id, id) NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE device_resource_status VALIDATE CONSTRAINT device_resource_status_organization_id_device_id_fkey_k;
ALTER TABLE device_resource_status DROP CONSTRAINT IF EXISTS device_resource_status_organization_id_device_id_fkey;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'device_software_status'::regclass AND conname = 'device_software_status_organization_id_device_id_fkey_k') THEN
    ALTER TABLE device_software_status ADD CONSTRAINT device_software_status_organization_id_device_id_fkey_k
      FOREIGN KEY (organization_id, device_id) REFERENCES device_org_key(organization_id, id) NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE device_software_status VALIDATE CONSTRAINT device_software_status_organization_id_device_id_fkey_k;
ALTER TABLE device_software_status DROP CONSTRAINT IF EXISTS device_software_status_organization_id_device_id_fkey;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'device_status'::regclass AND conname = 'device_status_organization_id_device_id_fkey_k') THEN
    ALTER TABLE device_status ADD CONSTRAINT device_status_organization_id_device_id_fkey_k
      FOREIGN KEY (organization_id, device_id) REFERENCES device_org_key(organization_id, id) NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE device_status VALIDATE CONSTRAINT device_status_organization_id_device_id_fkey_k;
ALTER TABLE device_status DROP CONSTRAINT IF EXISTS device_status_organization_id_device_id_fkey;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'device_user_seen'::regclass AND conname = 'device_user_seen_organization_id_device_id_fkey_k') THEN
    ALTER TABLE device_user_seen ADD CONSTRAINT device_user_seen_organization_id_device_id_fkey_k
      FOREIGN KEY (organization_id, device_id) REFERENCES device_org_key(organization_id, id) NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE device_user_seen VALIDATE CONSTRAINT device_user_seen_organization_id_device_id_fkey_k;
ALTER TABLE device_user_seen DROP CONSTRAINT IF EXISTS device_user_seen_organization_id_device_id_fkey;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'escrow_refusal'::regclass AND conname = 'escrow_refusal_organization_id_device_id_fkey_k') THEN
    ALTER TABLE escrow_refusal ADD CONSTRAINT escrow_refusal_organization_id_device_id_fkey_k
      FOREIGN KEY (organization_id, device_id) REFERENCES device_org_key(organization_id, id) NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE escrow_refusal VALIDATE CONSTRAINT escrow_refusal_organization_id_device_id_fkey_k;
ALTER TABLE escrow_refusal DROP CONSTRAINT IF EXISTS escrow_refusal_organization_id_device_id_fkey;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'escrow_secret'::regclass AND conname = 'escrow_secret_organization_id_device_id_fkey_k') THEN
    ALTER TABLE escrow_secret ADD CONSTRAINT escrow_secret_organization_id_device_id_fkey_k
      FOREIGN KEY (organization_id, device_id) REFERENCES device_org_key(organization_id, id) NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE escrow_secret VALIDATE CONSTRAINT escrow_secret_organization_id_device_id_fkey_k;
ALTER TABLE escrow_secret DROP CONSTRAINT IF EXISTS escrow_secret_organization_id_device_id_fkey;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'finding'::regclass AND conname = 'finding_organization_id_device_id_fkey_k') THEN
    ALTER TABLE finding ADD CONSTRAINT finding_organization_id_device_id_fkey_k
      FOREIGN KEY (organization_id, device_id) REFERENCES device_org_key(organization_id, id) NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE finding VALIDATE CONSTRAINT finding_organization_id_device_id_fkey_k;
ALTER TABLE finding DROP CONSTRAINT IF EXISTS finding_organization_id_device_id_fkey;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'installed_software'::regclass AND conname = 'installed_software_organization_id_device_id_fkey_k') THEN
    ALTER TABLE installed_software ADD CONSTRAINT installed_software_organization_id_device_id_fkey_k
      FOREIGN KEY (organization_id, device_id) REFERENCES device_org_key(organization_id, id) NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE installed_software VALIDATE CONSTRAINT installed_software_organization_id_device_id_fkey_k;
ALTER TABLE installed_software DROP CONSTRAINT IF EXISTS installed_software_organization_id_device_id_fkey;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'inventory_policy_result'::regclass AND conname = 'inventory_policy_result_organization_id_device_id_fkey_k') THEN
    ALTER TABLE inventory_policy_result ADD CONSTRAINT inventory_policy_result_organization_id_device_id_fkey_k
      FOREIGN KEY (organization_id, device_id) REFERENCES device_org_key(organization_id, id) NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE inventory_policy_result VALIDATE CONSTRAINT inventory_policy_result_organization_id_device_id_fkey_k;
ALTER TABLE inventory_policy_result DROP CONSTRAINT IF EXISTS inventory_policy_result_organization_id_device_id_fkey;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'revocation_request'::regclass AND conname = 'revocation_request_organization_id_device_id_fkey_k') THEN
    ALTER TABLE revocation_request ADD CONSTRAINT revocation_request_organization_id_device_id_fkey_k
      FOREIGN KEY (organization_id, device_id) REFERENCES device_org_key(organization_id, id) NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE revocation_request VALIDATE CONSTRAINT revocation_request_organization_id_device_id_fkey_k;
ALTER TABLE revocation_request DROP CONSTRAINT IF EXISTS revocation_request_organization_id_device_id_fkey;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'software_request'::regclass AND conname = 'software_request_organization_id_device_id_fkey_k') THEN
    ALTER TABLE software_request ADD CONSTRAINT software_request_organization_id_device_id_fkey_k
      FOREIGN KEY (organization_id, device_id) REFERENCES device_org_key(organization_id, id) NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE software_request VALIDATE CONSTRAINT software_request_organization_id_device_id_fkey_k;
ALTER TABLE software_request DROP CONSTRAINT IF EXISTS software_request_organization_id_device_id_fkey;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'software_request_withdrawal'::regclass AND conname = 'software_request_withdrawal_organization_id_device_id_fkey_k') THEN
    ALTER TABLE software_request_withdrawal ADD CONSTRAINT software_request_withdrawal_organization_id_device_id_fkey_k
      FOREIGN KEY (organization_id, device_id) REFERENCES device_org_key(organization_id, id) NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE software_request_withdrawal VALIDATE CONSTRAINT software_request_withdrawal_organization_id_device_id_fkey_k;
ALTER TABLE software_request_withdrawal DROP CONSTRAINT IF EXISTS software_request_withdrawal_organization_id_device_id_fkey;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'vulnerability_finding'::regclass AND conname = 'vulnerability_finding_organization_id_device_id_fkey_k') THEN
    ALTER TABLE vulnerability_finding ADD CONSTRAINT vulnerability_finding_organization_id_device_id_fkey_k
      FOREIGN KEY (organization_id, device_id) REFERENCES device_org_key(organization_id, id) NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE vulnerability_finding VALIDATE CONSTRAINT vulnerability_finding_organization_id_device_id_fkey_k;
ALTER TABLE vulnerability_finding DROP CONSTRAINT IF EXISTS vulnerability_finding_organization_id_device_id_fkey;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'config_rollout'::regclass AND conname = 'config_rollout_organization_id_canary_device_group_id_fkey_k') THEN
    ALTER TABLE config_rollout ADD CONSTRAINT config_rollout_organization_id_canary_device_group_id_fkey_k
      FOREIGN KEY (organization_id, canary_device_group_id) REFERENCES device_group_org_key(organization_id, id) ON DELETE SET NULL (canary_device_group_id) NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE config_rollout VALIDATE CONSTRAINT config_rollout_organization_id_canary_device_group_id_fkey_k;
ALTER TABLE config_rollout DROP CONSTRAINT IF EXISTS config_rollout_organization_id_canary_device_group_id_fkey;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'device_group_maintenance_window'::regclass AND conname = 'device_group_maintenance_wind_organization_id_device_group_fk_k') THEN
    ALTER TABLE device_group_maintenance_window ADD CONSTRAINT device_group_maintenance_wind_organization_id_device_group_fk_k
      FOREIGN KEY (organization_id, device_group_id) REFERENCES device_group_org_key(organization_id, id) ON DELETE CASCADE NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE device_group_maintenance_window VALIDATE CONSTRAINT device_group_maintenance_wind_organization_id_device_group_fk_k;
ALTER TABLE device_group_maintenance_window DROP CONSTRAINT IF EXISTS device_group_maintenance_wind_organization_id_device_group_fkey;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'device_group_member'::regclass AND conname = 'device_group_member_organization_id_device_group_id_fkey_k') THEN
    ALTER TABLE device_group_member ADD CONSTRAINT device_group_member_organization_id_device_group_id_fkey_k
      FOREIGN KEY (organization_id, device_group_id) REFERENCES device_group_org_key(organization_id, id) ON DELETE CASCADE NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE device_group_member VALIDATE CONSTRAINT device_group_member_organization_id_device_group_id_fkey_k;
ALTER TABLE device_group_member DROP CONSTRAINT IF EXISTS device_group_member_organization_id_device_group_id_fkey;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'enrollment_token'::regclass AND conname = 'enrollment_token_organization_id_device_group_id_fkey_k') THEN
    ALTER TABLE enrollment_token ADD CONSTRAINT enrollment_token_organization_id_device_group_id_fkey_k
      FOREIGN KEY (organization_id, device_group_id) REFERENCES device_group_org_key(organization_id, id) NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE enrollment_token VALIDATE CONSTRAINT enrollment_token_organization_id_device_group_id_fkey_k;
ALTER TABLE enrollment_token DROP CONSTRAINT IF EXISTS enrollment_token_organization_id_device_group_id_fkey;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'managed_file'::regclass AND conname = 'managed_file_organization_id_device_group_id_fkey_k') THEN
    ALTER TABLE managed_file ADD CONSTRAINT managed_file_organization_id_device_group_id_fkey_k
      FOREIGN KEY (organization_id, device_group_id) REFERENCES device_group_org_key(organization_id, id) ON DELETE CASCADE NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE managed_file VALIDATE CONSTRAINT managed_file_organization_id_device_group_id_fkey_k;
ALTER TABLE managed_file DROP CONSTRAINT IF EXISTS managed_file_organization_id_device_group_id_fkey;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'managed_unit'::regclass AND conname = 'managed_unit_organization_id_device_group_id_fkey_k') THEN
    ALTER TABLE managed_unit ADD CONSTRAINT managed_unit_organization_id_device_group_id_fkey_k
      FOREIGN KEY (organization_id, device_group_id) REFERENCES device_group_org_key(organization_id, id) ON DELETE CASCADE NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE managed_unit VALIDATE CONSTRAINT managed_unit_organization_id_device_group_id_fkey_k;
ALTER TABLE managed_unit DROP CONSTRAINT IF EXISTS managed_unit_organization_id_device_group_id_fkey;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'organization_rollout_settings'::regclass AND conname = 'organization_rollout_settings_organization_id_canary_devic_fk_k') THEN
    ALTER TABLE organization_rollout_settings ADD CONSTRAINT organization_rollout_settings_organization_id_canary_devic_fk_k
      FOREIGN KEY (organization_id, canary_device_group_id) REFERENCES device_group_org_key(organization_id, id) ON DELETE SET NULL (canary_device_group_id) NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE organization_rollout_settings VALIDATE CONSTRAINT organization_rollout_settings_organization_id_canary_devic_fk_k;
ALTER TABLE organization_rollout_settings DROP CONSTRAINT IF EXISTS organization_rollout_settings_organization_id_canary_devic_fkey;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'package_hold'::regclass AND conname = 'package_hold_organization_id_device_group_id_fkey_k') THEN
    ALTER TABLE package_hold ADD CONSTRAINT package_hold_organization_id_device_group_id_fkey_k
      FOREIGN KEY (organization_id, device_group_id) REFERENCES device_group_org_key(organization_id, id) ON DELETE CASCADE NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE package_hold VALIDATE CONSTRAINT package_hold_organization_id_device_group_id_fkey_k;
ALTER TABLE package_hold DROP CONSTRAINT IF EXISTS package_hold_organization_id_device_group_id_fkey;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'profile_assignment'::regclass AND conname = 'profile_assignment_organization_id_device_group_id_fkey_k') THEN
    ALTER TABLE profile_assignment ADD CONSTRAINT profile_assignment_organization_id_device_group_id_fkey_k
      FOREIGN KEY (organization_id, device_group_id) REFERENCES device_group_org_key(organization_id, id) ON DELETE CASCADE NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE profile_assignment VALIDATE CONSTRAINT profile_assignment_organization_id_device_group_id_fkey_k;
ALTER TABLE profile_assignment DROP CONSTRAINT IF EXISTS profile_assignment_organization_id_device_group_id_fkey;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'software_assignment'::regclass AND conname = 'software_assignment_organization_id_device_group_id_fkey_k') THEN
    ALTER TABLE software_assignment ADD CONSTRAINT software_assignment_organization_id_device_group_id_fkey_k
      FOREIGN KEY (organization_id, device_group_id) REFERENCES device_group_org_key(organization_id, id) ON DELETE CASCADE NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE software_assignment VALIDATE CONSTRAINT software_assignment_organization_id_device_group_id_fkey_k;
ALTER TABLE software_assignment DROP CONSTRAINT IF EXISTS software_assignment_organization_id_device_group_id_fkey;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'device_owner'::regclass AND conname = 'device_owner_organization_id_user_id_fkey_k') THEN
    ALTER TABLE device_owner ADD CONSTRAINT device_owner_organization_id_user_id_fkey_k
      FOREIGN KEY (organization_id, user_id) REFERENCES app_user_org_key(organization_id, id) ON DELETE CASCADE NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE device_owner VALIDATE CONSTRAINT device_owner_organization_id_user_id_fkey_k;
ALTER TABLE device_owner DROP CONSTRAINT IF EXISTS device_owner_organization_id_user_id_fkey;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'software_assignment'::regclass AND conname = 'software_assignment_user_fk_k') THEN
    ALTER TABLE software_assignment ADD CONSTRAINT software_assignment_user_fk_k
      FOREIGN KEY (organization_id, user_id) REFERENCES app_user_org_key(organization_id, id) ON DELETE CASCADE NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE software_assignment VALIDATE CONSTRAINT software_assignment_user_fk_k;
ALTER TABLE software_assignment DROP CONSTRAINT IF EXISTS software_assignment_user_fk;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'software_request'::regclass AND conname = 'software_request_organization_id_user_id_fkey_k') THEN
    ALTER TABLE software_request ADD CONSTRAINT software_request_organization_id_user_id_fkey_k
      FOREIGN KEY (organization_id, user_id) REFERENCES app_user_org_key(organization_id, id) ON DELETE SET NULL (user_id) NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE software_request VALIDATE CONSTRAINT software_request_organization_id_user_id_fkey_k;
ALTER TABLE software_request DROP CONSTRAINT IF EXISTS software_request_organization_id_user_id_fkey;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'user_group_member'::regclass AND conname = 'user_group_member_organization_id_user_id_fkey_k') THEN
    ALTER TABLE user_group_member ADD CONSTRAINT user_group_member_organization_id_user_id_fkey_k
      FOREIGN KEY (organization_id, user_id) REFERENCES app_user_org_key(organization_id, id) ON DELETE CASCADE NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE user_group_member VALIDATE CONSTRAINT user_group_member_organization_id_user_id_fkey_k;
ALTER TABLE user_group_member DROP CONSTRAINT IF EXISTS user_group_member_organization_id_user_id_fkey;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'device_software_status'::regclass AND conname = 'device_software_status_organization_id_catalog_entry_id_fkey_k') THEN
    ALTER TABLE device_software_status ADD CONSTRAINT device_software_status_organization_id_catalog_entry_id_fkey_k
      FOREIGN KEY (organization_id, catalog_entry_id) REFERENCES software_catalog_entry_org_key(organization_id, id) ON DELETE CASCADE NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE device_software_status VALIDATE CONSTRAINT device_software_status_organization_id_catalog_entry_id_fkey_k;
ALTER TABLE device_software_status DROP CONSTRAINT IF EXISTS device_software_status_organization_id_catalog_entry_id_fkey;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'software_assignment'::regclass AND conname = 'software_assignment_organization_id_catalog_entry_id_fkey_k') THEN
    ALTER TABLE software_assignment ADD CONSTRAINT software_assignment_organization_id_catalog_entry_id_fkey_k
      FOREIGN KEY (organization_id, catalog_entry_id) REFERENCES software_catalog_entry_org_key(organization_id, id) ON DELETE CASCADE NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE software_assignment VALIDATE CONSTRAINT software_assignment_organization_id_catalog_entry_id_fkey_k;
ALTER TABLE software_assignment DROP CONSTRAINT IF EXISTS software_assignment_organization_id_catalog_entry_id_fkey;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'software_request'::regclass AND conname = 'software_request_organization_id_catalog_entry_id_fkey_k') THEN
    ALTER TABLE software_request ADD CONSTRAINT software_request_organization_id_catalog_entry_id_fkey_k
      FOREIGN KEY (organization_id, catalog_entry_id) REFERENCES software_catalog_entry_org_key(organization_id, id) ON DELETE CASCADE NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE software_request VALIDATE CONSTRAINT software_request_organization_id_catalog_entry_id_fkey_k;
ALTER TABLE software_request DROP CONSTRAINT IF EXISTS software_request_organization_id_catalog_entry_id_fkey;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'software_request_withdrawal'::regclass AND conname = 'software_request_withdrawal_organization_id_catalog_entry__fk_k') THEN
    ALTER TABLE software_request_withdrawal ADD CONSTRAINT software_request_withdrawal_organization_id_catalog_entry__fk_k
      FOREIGN KEY (organization_id, catalog_entry_id) REFERENCES software_catalog_entry_org_key(organization_id, id) ON DELETE CASCADE NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE software_request_withdrawal VALIDATE CONSTRAINT software_request_withdrawal_organization_id_catalog_entry__fk_k;
ALTER TABLE software_request_withdrawal DROP CONSTRAINT IF EXISTS software_request_withdrawal_organization_id_catalog_entry__fkey;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'notification_delivery'::regclass AND conname = 'notification_delivery_destination_id_organization_id_fkey_k') THEN
    ALTER TABLE notification_delivery ADD CONSTRAINT notification_delivery_destination_id_organization_id_fkey_k
      FOREIGN KEY (destination_id, organization_id) REFERENCES notification_destination_org_key(id, organization_id) ON DELETE CASCADE NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE notification_delivery VALIDATE CONSTRAINT notification_delivery_destination_id_organization_id_fkey_k;
ALTER TABLE notification_delivery DROP CONSTRAINT IF EXISTS notification_delivery_destination_id_organization_id_fkey;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'notification_delivery_event'::regclass AND conname = 'notification_delivery_event_destination_id_organization_id_fk_k') THEN
    ALTER TABLE notification_delivery_event ADD CONSTRAINT notification_delivery_event_destination_id_organization_id_fk_k
      FOREIGN KEY (destination_id, organization_id) REFERENCES notification_destination_org_key(id, organization_id) ON DELETE CASCADE NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE notification_delivery_event VALIDATE CONSTRAINT notification_delivery_event_destination_id_organization_id_fk_k;
ALTER TABLE notification_delivery_event DROP CONSTRAINT IF EXISTS notification_delivery_event_destination_id_organization_id_fkey;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'notification_destination_state'::regclass AND conname = 'notification_destination_stat_destination_id_organization__fk_k') THEN
    ALTER TABLE notification_destination_state ADD CONSTRAINT notification_destination_stat_destination_id_organization__fk_k
      FOREIGN KEY (destination_id, organization_id) REFERENCES notification_destination_org_key(id, organization_id) ON DELETE CASCADE NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE notification_destination_state VALIDATE CONSTRAINT notification_destination_stat_destination_id_organization__fk_k;
ALTER TABLE notification_destination_state DROP CONSTRAINT IF EXISTS notification_destination_stat_destination_id_organization__fkey;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'software_assignment'::regclass AND conname = 'software_assignment_user_group_fk_k') THEN
    ALTER TABLE software_assignment ADD CONSTRAINT software_assignment_user_group_fk_k
      FOREIGN KEY (organization_id, user_group_id) REFERENCES user_group_org_key(organization_id, id) ON DELETE CASCADE NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE software_assignment VALIDATE CONSTRAINT software_assignment_user_group_fk_k;
ALTER TABLE software_assignment DROP CONSTRAINT IF EXISTS software_assignment_user_group_fk;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'user_group_member'::regclass AND conname = 'user_group_member_organization_id_group_id_fkey_k') THEN
    ALTER TABLE user_group_member ADD CONSTRAINT user_group_member_organization_id_group_id_fkey_k
      FOREIGN KEY (organization_id, group_id) REFERENCES user_group_org_key(organization_id, id) ON DELETE CASCADE NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE user_group_member VALIDATE CONSTRAINT user_group_member_organization_id_group_id_fkey_k;
ALTER TABLE user_group_member DROP CONSTRAINT IF EXISTS user_group_member_organization_id_group_id_fkey;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'profile_assignment'::regclass AND conname = 'profile_assignment_organization_id_profile_id_fkey_k') THEN
    ALTER TABLE profile_assignment ADD CONSTRAINT profile_assignment_organization_id_profile_id_fkey_k
      FOREIGN KEY (organization_id, profile_id) REFERENCES permission_profile_org_key(organization_id, id) NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE profile_assignment VALIDATE CONSTRAINT profile_assignment_organization_id_profile_id_fkey_k;
ALTER TABLE profile_assignment DROP CONSTRAINT IF EXISTS profile_assignment_organization_id_profile_id_fkey;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'bundle'::regclass AND conname = 'bundle_organization_id_config_rollout_id_fkey_k') THEN
    ALTER TABLE bundle ADD CONSTRAINT bundle_organization_id_config_rollout_id_fkey_k
      FOREIGN KEY (organization_id, config_rollout_id) REFERENCES config_rollout_org_key(organization_id, id) ON DELETE SET NULL (config_rollout_id) NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE bundle VALIDATE CONSTRAINT bundle_organization_id_config_rollout_id_fkey_k;
ALTER TABLE bundle DROP CONSTRAINT IF EXISTS bundle_organization_id_config_rollout_id_fkey;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'software_catalog_entry'::regclass AND conname = 'software_catalog_entry_organization_id_source_id_fkey_k') THEN
    ALTER TABLE software_catalog_entry ADD CONSTRAINT software_catalog_entry_organization_id_source_id_fkey_k
      FOREIGN KEY (organization_id, source_id) REFERENCES software_source_org_key(organization_id, id) NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE software_catalog_entry VALIDATE CONSTRAINT software_catalog_entry_organization_id_source_id_fkey_k;
ALTER TABLE software_catalog_entry DROP CONSTRAINT IF EXISTS software_catalog_entry_organization_id_source_id_fkey;
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'notification_delivery_event'::regclass AND conname = 'notification_delivery_event_delivery_id_organization_id_fkey_k') THEN
    ALTER TABLE notification_delivery_event ADD CONSTRAINT notification_delivery_event_delivery_id_organization_id_fkey_k
      FOREIGN KEY (delivery_id, organization_id) REFERENCES notification_delivery_org_key(id, organization_id) ON DELETE CASCADE NOT VALID;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE notification_delivery_event VALIDATE CONSTRAINT notification_delivery_event_delivery_id_organization_id_fkey_k;
ALTER TABLE notification_delivery_event DROP CONSTRAINT IF EXISTS notification_delivery_event_delivery_id_organization_id_fkey;

-- +goose Down
