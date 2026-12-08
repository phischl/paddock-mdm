// Package changerequest holds the states and rules of a four-eyes change request (plan M21 §3.6, ADR 0061 decision 3):
// a refused high-risk operation stored until a second organization administrator approves, rejects or it expires.
package changerequest

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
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

// States lists every state, for the list filter.
var States = []string{StateRequested, StateExecuted, StateFailed, StateRejected, StateCancelled, StateExpired}

// Validity is how long a request waits for its decision (ADR 0061 decision 3).
const Validity = 7 * 24 * time.Hour

// RetentionDays is how long a request is kept after it left requested (plan M21 decision 32).
const RetentionDays = 400

// ResultStale is the result_code of an approved request whose target changed since it was requested.
const ResultStale = "stale_request"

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

// Final reports whether state ends the request.
func Final(state string) bool { return state != StateRequested }

// Valid reports whether state is a state of a change request.
func Valid(state string) bool { return slices.Contains(States, state) }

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
