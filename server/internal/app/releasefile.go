package app

import (
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/pkg/command"
	"github.com/phischl/paddock-mdm/server/internal/adapters/postgres/pgstore"
	"github.com/phischl/paddock-mdm/server/internal/domain/audit"
	"github.com/phischl/paddock-mdm/server/internal/domain/devicecommand"
	"github.com/phischl/paddock-mdm/server/internal/platform/db"
	"github.com/phischl/paddock-mdm/server/internal/problem"
)

// ReleaseFileDelivery reports whether a command is an uninstall requested with delivery release_file (plan M20
// decision 35), whose signed envelope the worker keeps for the download.
func ReleaseFileDelivery(c pgstore.DeviceCommand) bool {
	if c.Type != command.TypeUninstall {
		return false
	}
	var p command.UninstallParams
	return json.Unmarshal(c.Params, &p) == nil && p.Delivery == command.DeliveryReleaseFile
}

// StoreReleaseFile keeps the signed envelope of a release-file uninstall the worker publishes (plan M20 decision 36);
// a republish keeps the first copy.
func (d *DeviceCommands) StoreReleaseFile(ctx context.Context, c pgstore.DeviceCommand, envelope []byte) error {
	return d.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		return q.InsertDeviceReleaseFile(ctx, pgstore.InsertDeviceReleaseFileParams{CommandID: c.ID, DeviceID: c.DeviceID,
			Envelope: envelope})
	})
}

// DeleteEndedReleaseFiles deletes the release files of the context's organization whose command is no longer open
// (finished, expired, cancelled or withdrawn) and returns how many (worker, plan M20 decision 36).
func (d *DeviceCommands) DeleteEndedReleaseFiles(ctx context.Context) (int64, error) {
	var n int64
	err := d.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		var err error
		n, err = q.DeleteEndedDeviceReleaseFiles(ctx)
		return err
	})
	return n, err
}

// ReleaseFile is the offline release file of a device's open uninstall (command.ReleaseFile without the version).
type ReleaseFile struct {
	DeviceID  uuid.UUID
	Hostname  string
	ExpiresAt time.Time
	Envelope  []byte
}

// DownloadReleaseFile returns the release file of the device's open uninstall requested with delivery release_file
// (audited: device.release_file_downloaded, with a step-up; plan M20 decision 37). invalid_state when the device has
// no such open uninstall, its command is no longer open or the worker has not stored the envelope yet.
func (u *Uninstalls) DownloadReleaseFile(ctx context.Context, deviceID uuid.UUID) (ReleaseFile, error) {
	spec := SpecReleaseFileDownload
	spec.Target = &audit.Target{Type: "device", ID: deviceID.String()}
	var out ReleaseFile
	err := u.runner.RunTx(ctx, ScopeOrg, spec, func(ctx context.Context, q *pgstore.Queries, rec Recorder) error {
		dev, err := q.GetDevice(ctx, deviceID)
		if err != nil {
			return notFound(err)
		}
		rec.SetTarget(audit.Target{Type: "device", ID: deviceID.String(), Display: dev.Hostname})
		rec.SetParam("hostname", dev.Hostname)
		if dev.UninstallRequestedAt == nil || dev.UninstalledAt != nil || !dev.UninstallCommandID.Valid {
			return problem.InvalidState.WithDetail("no uninstall with a release file is open for this device")
		}
		cmd, err := q.GetDeviceCommand(ctx, dev.UninstallCommandID.UUID)
		if err != nil && !db.IsNoRows(err) {
			return err
		}
		if err != nil || !ReleaseFileDelivery(cmd) {
			return problem.InvalidState.WithDetail("no uninstall with a release file is open for this device")
		}
		rec.SetParam("command_id", cmd.ID.String())
		rec.SetParam("expires_at", cmd.ExpiresAt.UTC().Format(time.RFC3339))
		now := u.now()
		if (cmd.Status != devicecommand.StatusPending && cmd.Status != devicecommand.StatusDelivered) || !now.Before(cmd.ExpiresAt) {
			return problem.InvalidState.WithDetail("the uninstall command is no longer open")
		}
		f, err := q.GetDeviceReleaseFile(ctx, cmd.ID)
		if db.IsNoRows(err) {
			return problem.InvalidState.WithDetail("the release file is not ready yet; try again in a minute")
		}
		if err != nil {
			return err
		}
		if _, err := q.RecordDeviceReleaseFileDownload(ctx, pgstore.RecordDeviceReleaseFileDownloadParams{
			CommandID: cmd.ID, DownloadedAt: now.UTC(),
		}); err != nil {
			return err
		}
		out = ReleaseFile{DeviceID: deviceID, Hostname: dev.Hostname, ExpiresAt: cmd.ExpiresAt.UTC(), Envelope: f.Envelope}
		return nil
	})
	return out, err
}
