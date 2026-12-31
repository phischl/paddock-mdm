// Package changerequest holds the states and rules of a four-eyes change request (plan M21 §3.6, ADR 0061 decision 3):
// a refused high-risk operation stored until a second organization administrator approves, rejects or it expires.
package changerequest

import (
	"crypto/sha256"
	"encoding/hex"
	"time"
	"unicode/utf8"

	"github.com/phischl/paddock-mdm/pkg/canonicaljson"
)

// States of a change request. Requested is the only open state; every other one is final.
const (
	StateRequested = "requested"
	StateExecuted  = "executed"
	StateFailed    = "failed"
	StateRejected  = "rejected"
	StateCancelled = "cancelled"
	StateExpired   = "expired"
)

// Validity is how long a request waits for its decision (ADR 0061 decision 3).
const Validity = 7 * 24 * time.Hour

// RetentionDays is how long a request is kept after it left requested (plan M21 decision 32).
const RetentionDays = 400

// ResultStale is the result_code of an approved request whose target changed since it was requested.
const ResultStale = "stale_request"

// ResultInterrupted is the result_code of an approved request whose execution never finished (the server stopped in
// between) and that carries no marker; its change did not commit, because a gated change ends its request in the
// executing transaction and an operation with an identity provider step marks it when its change commits.
const ResultInterrupted = "interrupted"

// ResultOutcomeUnknown is the result_code of an approved request whose change committed with its marker while the end
// of its execution was not recorded (the server stopped or the recording failed after the identity provider step): the
// change may be in effect (plan M21 amendment 2026-12-15 a, P2).
const ResultOutcomeUnknown = "outcome_unknown"

// Bounds of the texts of a request.
const (
	ReasonMin    = 2
	ReasonMax    = 500
	ChangeRefMax = 200
)

// ValidReason reports whether a request or decision reason has 2 to 500 characters.
func ValidReason(s string) bool {
	n := utf8.RuneCountInString(s)
	return n >= ReasonMin && n <= ReasonMax
}

// ValidChangeRef reports whether an optional change reference has at most 200 characters.
func ValidChangeRef(s string) bool { return utf8.RuneCountInString(s) <= ChangeRefMax }

// BodySHA256 is the hex SHA-256 of the canonical JSON of a request body: the audit events name the body by it and never
// carry the body itself (plan M21 §6.5).
func BodySHA256(body []byte) (string, error) {
	canonical, err := canonicaljson.Transform(body)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}
