-- Offline release files (plan M20 decisions 36 and 37).

-- name: InsertDeviceReleaseFile :exec
-- The worker stores the envelope when it publishes the command; a republish signs the same payload again and keeps
-- the first copy.
INSERT INTO device_release_file (command_id, organization_id, device_id, envelope)
VALUES (@command_id, current_setting('paddock.org_id')::uuid, @device_id, @envelope)
ON CONFLICT (command_id) DO NOTHING;

-- name: GetDeviceReleaseFile :one
SELECT * FROM device_release_file WHERE command_id = @command_id;

-- name: RecordDeviceReleaseFileDownload :execrows
UPDATE device_release_file SET downloads = downloads + 1, last_downloaded_at = @downloaded_at::timestamptz
WHERE command_id = @command_id;

-- name: DeleteEndedDeviceReleaseFiles :execrows
-- A file leaves once its command is no longer open: finished, expired, cancelled or withdrawn.
DELETE FROM device_release_file f USING device_command c
WHERE c.id = f.command_id AND c.status NOT IN ('pending', 'delivered');
