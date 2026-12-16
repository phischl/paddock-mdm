-- Change triggers and binary content of managed files (ADR 0062, plan M22 decision 5, PDK-1183). content_encoding
-- says how content is stored: 'text' is the file itself, 'base64' is the standard base64 of its bytes (at most 512 KiB
-- decoded, enforced by the API). triggers are the named reactions of the closed list of pkg/policy.ValidateTrigger
-- that the agent runs when the file changes. Existing rows keep text content and no triggers. The table keeps its RLS
-- policy and grants. Forward-only: there is no Down migration.
-- +goose Up
ALTER TABLE managed_file
  ADD COLUMN content_encoding text NOT NULL DEFAULT 'text' CHECK (content_encoding IN ('text', 'base64')),
  ADD COLUMN triggers text[] NOT NULL DEFAULT '{}';
