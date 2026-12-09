// Package command defines device commands (architecture §11.4, plan M4a decisions 1–3): the closed registry of
// command types with their lifetimes, the canonical payload and its DSSE envelope signed with the command-signing
// key, and the verification a device runs before it executes a command.
package command

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/phischl/paddock-mdm/pkg/bundle"
	"github.com/phischl/paddock-mdm/pkg/canonicaljson"
	"github.com/phischl/paddock-mdm/pkg/dsse"
)

// PayloadType is the DSSE payload type of commands.
const PayloadType = "application/vnd.paddock.command.v1+json"

// Command types (closed registry).
const (
	TypeRotateAdminPassword = "rotate_admin_password"
	// TypeDeleteSelfLock removes the stored self-lock token of the dead man's switch after the organization turned
	// the switch off (plan M4c decision 15).
	TypeDeleteSelfLock = "delete_self_lock"
	// TypeInstallNow installs or upgrades the named packages at once (plan M5b decision 3).
	TypeInstallNow = "install_now"
	// TypeUninstall removes Paddock from the device (plan M8d decision 35).
	TypeUninstall = "uninstall"
	// TypeEncryptDisk encrypts the unencrypted root volume in place after one restart (ADR 0039 decision 1).
	TypeEncryptDisk = "encrypt_disk"
	// TypeEncryptDiskAbort cancels a conversion the device has received but not executed at a restart (plan M8e
	// decision 27).
	TypeEncryptDiskAbort = "encrypt_disk_abort"
	// TypeCollectStatus collects Paddock's own diagnostics of the device, seals and uploads them (ADR 0048 decision 1).
	TypeCollectStatus = "collect_status"
)

// CollectStatusParams are the params of collect_status: the diagnostics request (its ID equals the command ID) and the
// administrator's reason, which the device shows to the user (ADR 0048 decisions 1 and 6).
type CollectStatusParams struct {
	RequestID string `json:"request_id"`
	Reason    string `json:"reason"`
}

// Refusal reasons of CollectStatusResult.
const (
	CollectStatusInvalidParams = "invalid_params"
	CollectStatusUploadRefused = "upload_refused"
	CollectStatusUploadFailed  = "upload_failed"
	CollectStatusCollectFailed = "collect_failed"
	CollectStatusTooLarge      = "too_large"
)

// CollectStatusResult is the command result of collect_status: the facts of the uploaded bundle, or the reason it was
// not uploaded.
type CollectStatusResult struct {
	Uploaded         bool     `json:"uploaded"`
	Files            int      `json:"files,omitempty"`
	Bytes            int64    `json:"bytes,omitempty"`
	TruncatedEntries []string `json:"truncated_entries,omitempty"`
	NotifiedSessions int      `json:"notified_sessions"`
	Reason           string   `json:"reason,omitempty"`
}

// EncryptDiskParams are the params of encrypt_disk (ADR 0039 decision 1). The device takes the unlock mode and the
// boot PIN length from its bundle, never from the command.
type EncryptDiskParams struct {
	ConversionID string `json:"conversion_id"`
}

// EncryptDiskAccepted is the command result the agent posts when it starts the preparation, or the refusal.
type EncryptDiskAccepted struct {
	Accepted bool     `json:"accepted"`
	Reason   string   `json:"reason,omitempty"`  // invalid_params, revocation_pending, uninstall_pending, not_eligible
	Reasons  []string `json:"reasons,omitempty"` // the preflight reasons for not_eligible
}

// EncryptDiskAbortParams name the conversion to abort.
type EncryptDiskAbortParams struct {
	ConversionID string `json:"conversion_id"`
}

// EncryptDiskAbortResult is the command result of encrypt_disk_abort.
type EncryptDiskAbortResult struct {
	Aborted bool   `json:"aborted"`
	Reason  string `json:"reason,omitempty"` // when not aborted: invalid_params, unknown_conversion, not_abortable
}

// Uninstall modes (ADR 0037 decision 4).
const (
	UninstallLeave = "leave" // remove Paddock, keep everything else working
	UninstallReset = "reset" // remove Paddock, Himmelblau, managed files and the managed local administrator
)

// Uninstall deliveries (plan M20 decision 35, ADR 0059 decision 3): online through the check-in, or additionally as a
// release file an administrator downloads and root hands to `paddockd unenroll --release`.
const (
	DeliveryOnline      = "online"
	DeliveryReleaseFile = "release_file"
)

// UninstallParams are the params of uninstall.
type UninstallParams struct {
	Mode           string `json:"mode"`
	ClearTPM       bool   `json:"clear_tpm,omitempty"`        // reset only
	KeepLocalAdmin bool   `json:"keep_local_admin,omitempty"` // reset only
	Delivery       string `json:"delivery,omitempty"`         // "" means DeliveryOnline
}

// ReleaseFileVersion is the format version of a release file.
const ReleaseFileVersion = 1

// MaxReleaseFileSize bounds a release file: the base64 envelope plus a few short fields.
const MaxReleaseFileSize = 32 << 10

// ReleaseFile is the offline release file (plan M20 decisions 37 and 38): the signed uninstall command of one device
// as the worker published it. DeviceID, Hostname and ExpiresAt are unsigned hints for the person handling the file;
// the device trusts only the verified Command.
type ReleaseFile struct {
	PaddockRelease int       `json:"paddock_release"`
	DeviceID       string    `json:"device_id"`
	Hostname       string    `json:"hostname"`
	ExpiresAt      time.Time `json:"expires_at"`
	Command        []byte    `json:"command"` // the DSSE envelope, base64 in JSON
}

// ErrReleaseFile means the data is no release file of a known version.
var ErrReleaseFile = errors.New("command: not a Paddock release file")

// ParseReleaseFile decodes a release file; it does not verify the command.
func ParseReleaseFile(data []byte) (ReleaseFile, error) {
	if len(data) > MaxReleaseFileSize {
		return ReleaseFile{}, fmt.Errorf("%w: larger than %d bytes", ErrReleaseFile, MaxReleaseFileSize)
	}
	var f ReleaseFile
	if err := json.Unmarshal(data, &f); err != nil {
		return ReleaseFile{}, fmt.Errorf("%w: %v", ErrReleaseFile, err)
	}
	if f.PaddockRelease != ReleaseFileVersion {
		return ReleaseFile{}, fmt.Errorf("%w: version %d", ErrReleaseFile, f.PaddockRelease)
	}
	if len(f.Command) == 0 || len(f.Command) > MaxEnvelopeSize {
		return ReleaseFile{}, fmt.Errorf("%w: missing or oversized command", ErrReleaseFile)
	}
	return f, nil
}

// UninstallAccepted is the command result the agent posts before it starts the removal.
type UninstallAccepted struct {
	Accepted bool   `json:"accepted"`
	Reason   string `json:"reason,omitempty"` // when not accepted: invalid_params, revocation_pending, helper_failed, conversion_pending
}

// MaxInstallPackages bounds the packages of one install_now command.
const MaxInstallPackages = 20

// InstallNowParams are the params of install_now.
type InstallNowParams struct {
	Packages []string `json:"packages"`
}

// InstallNowResult is the result of install_now: the packages installed or upgraded and those that failed.
type InstallNowResult struct {
	Installed      []string `json:"installed"`
	Failed         []string `json:"failed"`
	RebootRequired bool     `json:"reboot_required"`
	Reason         string   `json:"reason,omitempty"` // e.g. timeout, invalid_params
}

// lifetimes are the registered types with their default lifetime (architecture §11.4).
var lifetimes = map[string]time.Duration{
	TypeRotateAdminPassword: 7 * 24 * time.Hour,
	TypeDeleteSelfLock:      30 * 24 * time.Hour,
	TypeInstallNow:          24 * time.Hour,
	TypeUninstall:           7 * 24 * time.Hour,
	TypeEncryptDisk:         7 * 24 * time.Hour,
	TypeEncryptDiskAbort:    7 * 24 * time.Hour,
	TypeCollectStatus:       time.Hour,
}

// Lifetime returns the default lifetime of a registered type; ok is false for any other type.
func Lifetime(typ string) (d time.Duration, ok bool) {
	d, ok = lifetimes[typ]
	return d, ok
}

// Types returns the registered command types in sorted order.
func Types() []string {
	return slices.Sorted(maps.Keys(lifetimes))
}

// ClockTolerance is the device clock skew Verify accepts around issued_at and expires_at.
const ClockTolerance = 5 * time.Minute

// MaxEnvelopeSize bounds a command envelope.
const MaxEnvelopeSize = 16 << 10

// Command is the signed payload. Params never carry a secret: they are signed, not encrypted, stored in plain text
// and listed in the admin API (DeviceCommand.params); a command that needs a secret references it (for example an
// escrow generation), never embeds it.
type Command struct {
	CommandID      string          `json:"command_id"`
	DeviceID       string          `json:"device_id"`
	OrganizationID string          `json:"organization_id"`
	Type           string          `json:"type"`
	Params         json.RawMessage `json:"params"` // a JSON object, {} without parameters
	IssuedAt       time.Time       `json:"issued_at"`
	ExpiresAt      time.Time       `json:"expires_at"`
}

// Encode returns the canonical JSON payload (RFC 8785); nil params are encoded as {}.
func Encode(c Command) ([]byte, error) {
	if len(c.Params) == 0 {
		c.Params = json.RawMessage(`{}`)
	}
	c.IssuedAt, c.ExpiresAt = c.IssuedAt.UTC(), c.ExpiresAt.UTC()
	return canonicaljson.Marshal(c)
}

// Trust holds the trusted command-signing keys by key ID.
type Trust struct{ Keys map[string]ed25519.PublicKey }

// TrustFromKeys builds a Trust from the keys of a bundle.
func TrustFromKeys(keys []bundle.SigningKey) (Trust, error) {
	t := Trust{Keys: map[string]ed25519.PublicKey{}}
	for _, k := range keys {
		pub, err := base64.StdEncoding.DecodeString(k.PublicKey)
		if err != nil || len(pub) != ed25519.PublicKeySize {
			return Trust{}, fmt.Errorf("command: invalid public key %q", k.KeyID)
		}
		t.Keys[k.KeyID] = pub
	}
	if len(t.Keys) == 0 {
		return Trust{}, errors.New("command: no trusted keys")
	}
	return t, nil
}

// Verification errors.
var (
	ErrSignature   = errors.New("command: signature invalid or not from a trusted key")
	ErrMalformed   = errors.New("command: unsupported payload type or malformed payload")
	ErrWrongDevice = errors.New("command: device or organization does not match")
	ErrExpired     = errors.New("command: expired")
	ErrNotYetValid = errors.New("command: issued in the future")
)

// Verify checks, in this order, the DSSE signature against any trusted key, the payload type and encoding, device
// and organization, and the lifetime on the device clock now with ClockTolerance. It returns the command or one of
// the verification errors. Whether the device executed the command before is the caller's check.
func Verify(envelope []byte, trust Trust, deviceID, orgID string, now time.Time) (*Command, error) {
	if len(envelope) > MaxEnvelopeSize {
		return nil, fmt.Errorf("%w: envelope larger than %d bytes", ErrMalformed, MaxEnvelopeSize)
	}
	env, payload, err := dsse.Decode(envelope)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSignature, err)
	}
	if _, err := env.VerifyEd25519(payload, trust.Keys); err != nil {
		return nil, ErrSignature
	}
	if env.PayloadType != PayloadType {
		return nil, fmt.Errorf("%w: payload type %q", ErrMalformed, env.PayloadType)
	}
	var c Command
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	if c.CommandID == "" || c.Type == "" || c.IssuedAt.IsZero() || !c.ExpiresAt.After(c.IssuedAt) {
		return nil, fmt.Errorf("%w: missing command_id, type or lifetime", ErrMalformed)
	}
	if c.DeviceID != deviceID || c.OrganizationID != orgID {
		return nil, ErrWrongDevice
	}
	if now.Add(ClockTolerance).Before(c.IssuedAt) {
		return nil, ErrNotYetValid
	}
	if !now.Before(c.ExpiresAt.Add(ClockTolerance)) {
		return nil, ErrExpired
	}
	return &c, nil
}
