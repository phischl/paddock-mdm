package admin

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestLimitBodyManagedFiles (PDK-1183, plan M22 decision 5): a managed file's create and update read up to
// managedFileBodyBytes, so the base64 of a 512 KiB file reaches the use case; every other request keeps maxBodyBytes.
// limitBody reads one byte beyond a limit, so the first refused size is the limit plus two.
func TestLimitBodyManagedFiles(t *testing.T) {
	read := func(method, path string, size int) error {
		var err error
		h := limitBody(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { _, err = io.ReadAll(r.Body) }))
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(method, path, strings.NewReader(strings.Repeat("a", size))))
		return err
	}
	for _, tc := range []struct {
		method, path string
		size         int
		ok           bool
	}{
		{http.MethodPost, "/api/v1/managed-files", managedFileBodyBytes, true},
		{http.MethodPost, "/api/v1/managed-files", managedFileBodyBytes + 2, false},
		{http.MethodPatch, "/api/v1/managed-files/0193f1b2-0000-7000-8000-000000000001", managedFileBodyBytes, true},
		{http.MethodPatch, "/api/v1/managed-files/0193f1b2-0000-7000-8000-000000000001", managedFileBodyBytes + 2, false},
		{http.MethodPost, "/api/v1/managed-files/0193f1b2-0000-7000-8000-000000000001/confirm-sensitive", maxBodyBytes + 2, false},
		{http.MethodPost, "/api/v1/managed-units", maxBodyBytes + 2, false},
		{http.MethodPost, "/api/v1/managed-units", maxBodyBytes, true},
		// A sensitive base64 file held back by four-eyes approval is resubmitted as a change request (review 1 M1).
		{http.MethodPost, "/api/v1/change-requests", managedFileBodyBytes, true},
		{http.MethodPost, "/api/v1/change-requests", managedFileBodyBytes + 2, false},
		{http.MethodPost, "/api/v1/change-requests/0193f1b2-0000-7000-8000-000000000001/approve", maxBodyBytes + 2, false},
	} {
		if err := read(tc.method, tc.path, tc.size); (err == nil) != tc.ok {
			t.Errorf("%s %s with %d bytes: %v", tc.method, tc.path, tc.size, err)
		}
	}
}
