// Package ingest defines the messages the gateway publishes to exchange paddock.ingest and the worker consumes
// (architecture §8.1). The AMQP message_id is the natural key of each message.
package ingest

import (
	"encoding/json"
	"time"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/pkg/protocol"
)

// Enroll is an accepted enrollment request (routing key ingest.enroll.<org>, message_id = EnrollmentID). The
// gateway has verified proof of possession and that the token was usable at that time.
type Enroll struct {
	EnrollmentID   uuid.UUID         `json:"enrollment_id"`
	OrganizationID uuid.UUID         `json:"organization_id"`
	TokenSHA256    []byte            `json:"token_sha256"`
	KeyID          string            `json:"key_id"`
	PublicKey      []byte            `json:"public_key"` // SubjectPublicKeyInfo DER
	KeyProtection  string            `json:"key_protection"`
	Hostname       string            `json:"hostname"`
	HardwareUUID   string            `json:"hardware_uuid,omitempty"`
	MachineID      string            `json:"machine_id,omitempty"`
	OSRelease      map[string]string `json:"os_release,omitempty"`
	AgentVersion   string            `json:"agent_version"`
	// EnrollmentMethod is "", autoinstall or adopted, as the device asserts it (plan M11 decision 40): it only selects
	// enforce or report-only, never more trust.
	EnrollmentMethod string    `json:"enrollment_method,omitempty"`
	ReceivedAt       time.Time `json:"received_at"`
}

// Heartbeat is one check-in (routing key ingest.heartbeat.<org>, message_id random). Seq is the sequence number the
// gateway issued; ReportedSeq the Paddock-Seq the device sent. CloneSuspected is set when ReportedSeq < ExpectedSeq
// - 1 (architecture §6.4). ExpectedSeq is the last delivered number (sd:<device>); it is 0 and CloneSuspected is
// false when none is cached (plan M2a amendment PDK-590).
type Heartbeat struct {
	DeviceID             uuid.UUID `json:"device_id"`
	OrganizationID       uuid.UUID `json:"organization_id"`
	ReceivedAt           time.Time `json:"received_at"`
	AppliedBundleVersion int64     `json:"applied_bundle_version"`
	AgentVersion         string    `json:"agent_version"`
	SchemaVersions       []int     `json:"schema_versions,omitempty"`
	// Arch is the architecture the agent reported (plan M8d decision 25).
	Arch string `json:"arch,omitempty"`
	// OSRelease is the validated id and version_id the agent reported (PDK-695); nil when it sent none or garbage.
	OSRelease      map[string]string `json:"os_release,omitempty"`
	Health         json.RawMessage   `json:"health,omitempty"`
	EventSeqHigh   int64             `json:"event_seq_high"`
	Seq            int64             `json:"seq"`
	ReportedSeq    int64             `json:"reported_seq"`
	ExpectedSeq    int64             `json:"expected_seq"`
	CloneSuspected bool              `json:"clone_suspected"`
	// ClockOffsetS is server time minus the device's signed timestamp in seconds (plan M8b decision 11).
	ClockOffsetS int64 `json:"clock_offset_s"`
	// DeliveredCommands are the commands the check-in response carried (plan M4a decision 3).
	DeliveredCommands []uuid.UUID `json:"delivered_commands,omitempty"`
	// FleetDeviceToken is the validated device token of fleetd the agent reported (ADR 0057); "" when it sent none or
	// garbage.
	FleetDeviceToken string `json:"fleet_device_token,omitempty"`
	// FleetEnrollmentResetAt is the agent's announced enrollment reset of fleetd within the accepted window; nil
	// otherwise (ADR 0057, H14).
	FleetEnrollmentResetAt *time.Time `json:"fleet_enrollment_reset_at,omitempty"`
	// SecretsPublicKey is the device's 32-byte X25519 encryption key the agent reported (plan M22 decision 16); nil
	// when it sent none or a value that is not the base64 of 32 bytes.
	SecretsPublicKey []byte `json:"secrets_public_key,omitempty"`
}

// Events is a batch of device events (routing key ingest.event.<org>, message_id random).
type Events struct {
	DeviceID       uuid.UUID        `json:"device_id"`
	OrganizationID uuid.UUID        `json:"organization_id"`
	ReceivedAt     time.Time        `json:"received_at"`
	Events         []protocol.Event `json:"events"`
}

// Escrow is an escrowed secret uploaded by a device (routing key ingest.escrow.<org>, message_id = EscrowID, plan M4a
// decision 12). Ciphertext is the RSA-OAEP ciphertext; only OpenBao can decrypt it. A LUKS header (plan M4b decision
// 10) has no ciphertext but the object key the gateway chose and the facts of the sealed object the device uploads
// there. DestroyIssued marks an upload the gateway refused because the device holds an issued Destroy (PDK-794): it
// carries no key material and no object key, and the worker records the refusal.
type Escrow struct {
	DeviceID       uuid.UUID  `json:"device_id"`
	OrganizationID uuid.UUID  `json:"organization_id"`
	EscrowID       uuid.UUID  `json:"escrow_id"`
	Kind           string     `json:"kind"`
	Generation     int64      `json:"generation"`
	Volume         *uuid.UUID `json:"volume,omitempty"` // the LUKS UUID of a header's volume (PDK-009)
	KeyVersion     int        `json:"key_version"`
	Ciphertext     []byte     `json:"ciphertext"`
	ObjectKey      string     `json:"object_key,omitempty"`
	WrappedDEK     []byte     `json:"wrapped_dek,omitempty"`
	Nonce          []byte     `json:"nonce,omitempty"`
	SHA256         string     `json:"sha256,omitempty"`
	Size           int64      `json:"size,omitempty"`
	ReceivedAt     time.Time  `json:"received_at"`
	DestroyIssued  bool       `json:"destroy_issued,omitempty"`
}

// DiagnosticsAnnounced is a device's announcement of a sealed diagnostics bundle (POST /v1/diagnostics, plan M12
// decision 5). It travels on the escrow ingest queue (routing key ingest.escrow.<org>, message_id "diagnostics:" +
// DiagnosticsID); the worker tells it from an Escrow by DiagnosticsID. DiagnosticsID is the collect_status command's
// ID. The gateway checked that the command is held for the device.
type DiagnosticsAnnounced struct {
	DiagnosticsID  uuid.UUID `json:"diagnostics_id"`
	DeviceID       uuid.UUID `json:"device_id"`
	OrganizationID uuid.UUID `json:"organization_id"`
	ObjectKey      string    `json:"object_key"`
	SHA256         string    `json:"sha256"`
	Size           int64     `json:"size"`
	Nonce          []byte    `json:"nonce"`
	WrappedDEK     []byte    `json:"wrapped_dek"`
	// KeyVersion is the escrow-wrap version of WrappedDEK; 0 when the agent did not report it (before PDK-749).
	KeyVersion int       `json:"key_version,omitempty"`
	ReceivedAt time.Time `json:"received_at"`
}

// CommandResult is the result of a device command (routing key ingest.command_result.<org>, message_id = CommandID +
// ":" + Status). The gateway checked that the command was pending for the device.
type CommandResult struct {
	DeviceID       uuid.UUID       `json:"device_id"`
	OrganizationID uuid.UUID       `json:"organization_id"`
	CommandID      uuid.UUID       `json:"command_id"`
	Status         string          `json:"status"`
	Result         json.RawMessage `json:"result,omitempty"`
	ReceivedAt     time.Time       `json:"received_at"`
}
