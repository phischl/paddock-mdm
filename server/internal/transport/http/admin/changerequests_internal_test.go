package admin

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/phischl/paddock-mdm/server/internal/problem"
)

// TestResolveOperationStrictBody: a stored body that is not exactly one JSON object of the operation's request type is
// refused with 422 before anything runs; the API's own request validation keeps these shapes out of a new request,
// so only a stored row could carry them (ADR 0061 decision 3).
func TestResolveOperationStrictBody(t *testing.T) {
	h := &handlers{}
	id := map[string]string{"id": "0193b6a6-3c4e-7000-8000-000000000001"}
	for name, body := range map[string]string{
		"trailing object":  `{"class":"full"}{"class":"none"}`,
		"trailing garbage": `{"class":"full"} x`,
		"array":            `["full"]`,
		"empty":            ``,
	} {
		if _, err := h.resolveOperation("updatePermissionProfile", id, json.RawMessage(body)); !errors.Is(err, problem.InvalidRequestUnprocessed) {
			t.Errorf("%s: %v, want 422", name, err)
		}
	}
	op, err := h.resolveOperation("updatePermissionProfile", id, json.RawMessage(`{"class":"full"} `))
	if err != nil || op == nil {
		t.Fatalf("one object with trailing blanks: %v", err)
	}
}
