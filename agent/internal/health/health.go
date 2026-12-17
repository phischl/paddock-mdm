// Package health is the agent's health endpoint: GET /health on the unix socket /run/paddock/agent.sock (plan M2b
// decision 14).
package health

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/phischl/paddock-mdm/pkg/protocol"
)

// Status values.
const (
	StatusOK          = "ok"
	StatusDegraded    = "degraded"
	StatusNotEnrolled = "not_enrolled"
)

// Report is the body of GET /health.
type Report struct {
	Status            string     `json:"status"`
	Version           string     `json:"version"`
	LastCheckinAt     *time.Time `json:"last_checkin_at"`
	LastBundleVersion int64      `json:"last_bundle_version"`
	LastError         string     `json:"last_error"`
	// SudoFlavor is the active sudo implementation, classic or sudo-rs (empty until detected).
	SudoFlavor string `json:"sudo_flavor,omitempty"`
	// Disk is the disk encryption of the device (nil until the first inventory).
	Disk *protocol.DiskHealth `json:"disk,omitempty"`
	// RebootRequired is set while a package asks for a reboot (/var/run/reboot-required, plan M5b decision 8).
	RebootRequired bool `json:"reboot_required"`
	// Reboot is the pending restart as the reboot manager sees it (plan M20 decision 13); nil while none is pending.
	Reboot *protocol.RebootStatus `json:"reboot,omitempty"`
	// RevokeCapabilities are the token features the installed paddock-revoke understands (`paddock-revoke
	// capabilities`); nil — not reported — when the call failed (a build before PDK-009, no paddock-revoke, a
	// timeout); the server then keeps the last reported value.
	RevokeCapabilities *[]string `json:"revoke_capabilities,omitempty"`
	// Components are the installed versions of paddockd, the supervisor, paddock-revoke, Himmelblau and fleetd (plan
	// M8d decision 52), "" for a component that is not installed; nil until the first check-in.
	Components map[string]string `json:"components,omitempty"`
	// Hostname is the kernel hostname at the check-in (os.Hostname(), plan M8h decision 8); the server keeps it as the
	// device's reported hostname.
	Hostname string `json:"hostname,omitempty"`
	// Software is the status of the software section after the last pass that ran it (plan M13a decision 27); nil
	// before. The check-in sends its items only when they changed or once a day (agent.checkinRequest).
	Software *protocol.SoftwareHealth `json:"software,omitempty"`
	// Network are the public keys of the device's WireGuard profiles (plan M22 decision 32). Only the check-in sets
	// it, when the keys changed, until a check-in with them succeeded, and once a day (agent.networkCheckin).
	Network *protocol.NetworkHealth `json:"network,omitempty"`
}

// State is the current health, shared between the run loop (writer) and the socket server (reader).
type State struct {
	mu sync.Mutex
	r  Report
}

// NewState creates the state for an agent version.
func NewState(version string) *State {
	return &State{r: Report{Status: StatusNotEnrolled, Version: version}}
}

// Update changes the report under the lock.
func (s *State) Update(fn func(r *Report)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fn(&s.r)
}

// Report returns a copy of the current report.
func (s *State) Report() Report {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.r
}

// Serve answers GET /health on the unix socket path (mode 0600) until ctx ends.
func Serve(ctx context.Context, path string, s *State) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { //nolint:gosec // /run/paddock; the socket itself is 0600
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove stale health socket: %w", err)
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return fmt.Errorf("health socket: %w", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = ln.Close()
		return err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(s.Report())
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(ln) }()
	select {
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		return srv.Shutdown(shutdown)
	case err := <-errCh:
		return err
	}
}

// Get reads the health report from the socket at path.
func Get(ctx context.Context, path string) (Report, error) {
	hc := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", path)
		},
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://agent/health", nil)
	if err != nil {
		return Report{}, err
	}
	res, err := hc.Do(req)
	if err != nil {
		return Report{}, err
	}
	defer func() { _ = res.Body.Close() }()
	var r Report
	return r, json.NewDecoder(res.Body).Decode(&r)
}
