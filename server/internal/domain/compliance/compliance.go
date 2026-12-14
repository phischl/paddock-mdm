// Package compliance is the daily compliance snapshot of an organization (plan M21 §3.4, amendment 2026-12-08 a, ADR
// 0060 decision 4): aggregate numbers only, sealed by the SHA-256 of their canonical JSON.
package compliance

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	"github.com/phischl/paddock-mdm/pkg/canonicaljson"
)

// Schema is the identifier of the metrics below. A change to a key or to the definition of a number needs a new
// identifier (plan M21 amendment 2026-12-08 a point 1).
const Schema = "paddock.compliance.v1"

// Metrics are the numbers of one snapshot. Every value is a count; nothing identifies a device or a person (plan M21
// decision 16).
type Metrics struct {
	Devices         Devices         `json:"devices"`
	Encryption      Encryption      `json:"encryption"`
	Agent           Agent           `json:"agent"`
	Contact         Contact         `json:"contact"`
	Updates         Updates         `json:"updates"`
	Vulnerabilities Vulnerabilities `json:"vulnerabilities"`
	Baseline        Baseline        `json:"baseline"`
	Findings        Findings        `json:"findings"`
	Configuration   Configuration   `json:"configuration"`
	Access          Access          `json:"access"`
}

// Devices counts the devices by state and the active ones in report-only mode.
type Devices struct {
	Active      int `json:"active"`
	Pending     int `json:"pending"`
	Quarantined int `json:"quarantined"`
	ReportOnly  int `json:"report_only"`
}

// Encryption counts the active devices by disk encryption bucket of the overview.
type Encryption struct {
	Compliant    int `json:"compliant"`
	NotEncrypted int `json:"not_encrypted"`
	Partial      int `json:"partial"`
	NotReported  int `json:"not_reported"`
}

// Agent counts the active devices on the current agent release and behind it.
type Agent struct {
	Current  int `json:"current"`
	Outdated int `json:"outdated"`
}

// Contact counts the active devices in the stale contact buckets.
type Contact struct {
	StaleWarning  int `json:"stale_warning"`
	StaleCritical int `json:"stale_critical"`
}

// Updates counts the active devices with overdue security updates and with a pending reboot.
type Updates struct {
	SecurityOverdue int `json:"security_overdue"`
	RebootPending   int `json:"reboot_pending"`
}

// Vulnerabilities counts the critical and the high CVEs and the devices past the patch SLA.
type Vulnerabilities struct {
	CVEsCritical   int `json:"cves_critical"`
	CVEsHigh       int `json:"cves_high"`
	DevicesPastSLA int `json:"devices_past_sla"`
}

// Baseline is the baseline switch (1 or 0), the device totals and the counts of every catalog check.
type Baseline struct {
	Enabled           int     `json:"enabled"`
	DevicesEvaluated  int     `json:"devices_evaluated"`
	DevicesAllPassing int     `json:"devices_all_passing"`
	Checks            []Check `json:"checks"`
}

// Check is one baseline check: its catalog key, whether the organization excepted it (1 or 0) and its device counts.
type Check struct {
	Key        string `json:"key"`
	Excepted   int    `json:"excepted"`
	Passing    int    `json:"passing"`
	Failing    int    `json:"failing"`
	Unanswered int    `json:"unanswered"`
}

// Findings counts the live tamper findings and those of them opened more than 168 hours ago.
type Findings struct {
	TamperOpen        int `json:"tamper_open"`
	TamperOpenOlder7d int `json:"tamper_open_older_7d"`
}

// Configuration counts the active devices with a failed resource.
type Configuration struct {
	DevicesFailed int `json:"devices_failed"`
}

// Access counts the members of the organization roles and the active API tokens.
type Access struct {
	OrgAdmins       int `json:"org_admins"`
	OrgOperators    int `json:"org_operators"`
	OrgAuditors     int `json:"org_auditors"`
	APITokensActive int `json:"api_tokens_active"`
}

// Canonical returns the RFC 8785 form of m, the bytes the hash is taken over.
func (m Metrics) Canonical() ([]byte, error) {
	if m.Baseline.Checks == nil {
		m.Baseline.Checks = []Check{}
	}
	out, err := canonicaljson.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("compliance metrics: %w", err)
	}
	return out, nil
}

// SHA256 returns the lowercase hex SHA-256 of the canonical JSON of m (plan M21 decision 15).
func (m Metrics) SHA256() (string, error) {
	doc, err := m.Canonical()
	if err != nil {
		return "", err
	}
	return HashDocument(doc)
}

// HashDocument returns the lowercase hex SHA-256 of the canonical form of a stored metrics document, so that a reader
// can check a snapshot row against its metrics_sha256 without decoding it.
func HashDocument(doc []byte) (string, error) {
	canonical, err := canonicaljson.Transform(doc)
	if err != nil {
		return "", fmt.Errorf("compliance metrics: %w", err)
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}
