package selfservice

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"github.com/phischl/paddock-mdm/agent/internal/reboot"
	"github.com/phischl/paddock-mdm/agent/internal/sessions"
)

// Codes of the reboot endpoints (plan M20 §6.3).
const (
	CodeForbidden       = "forbidden"
	CodeNotScheduled    = "not_scheduled"
	CodeNoDeferralsLeft = "no_deferrals_left"
)

// RebootControl is the reboot manager as the socket sees it.
type RebootControl interface {
	View() reboot.View
	Defer(ctx context.Context) (reboot.View, error)
}

// SetReboot hands the service the reboot manager the /v1/reboot endpoints answer from; without one they report that
// nothing is pending.
func (s *Service) SetReboot(r RebootControl) {
	s.mu.Lock()
	s.reboot = r
	s.mu.Unlock()
}

func (s *Service) rebootControl() RebootControl {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reboot
}

// rebootHandlers serves the endpoints behind the checks of limited alone: they work with a reboot section and no
// software section, so they do not need the applied bundle's self-service view (plan M20 decision 14).
func (s *Service) rebootHandlers(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/reboot", s.limited(func(w http.ResponseWriter, _ *http.Request, _ int) {
		reply(w, http.StatusOK, s.rebootView(), nil)
	}))
	mux.HandleFunc("POST /v1/reboot/defer", s.limited(func(w http.ResponseWriter, r *http.Request, uid int) {
		if !s.hasSession(r.Context(), uid) {
			reply(w, 0, nil, &Problem{Status: http.StatusForbidden, Code: CodeForbidden, Detail: "only a user with a session on this device can defer the restart"})
			return
		}
		ctl := s.rebootControl()
		if ctl == nil {
			reply(w, 0, nil, &Problem{Status: http.StatusConflict, Code: CodeNotScheduled, Detail: "no restart is scheduled"})
			return
		}
		v, err := ctl.Defer(r.Context())
		switch {
		case errors.Is(err, reboot.ErrNotScheduled):
			err = &Problem{Status: http.StatusConflict, Code: CodeNotScheduled, Detail: "no restart is scheduled"}
		case errors.Is(err, reboot.ErrNoDeferralsLeft):
			err = &Problem{Status: http.StatusConflict, Code: CodeNoDeferralsLeft, Detail: "no deferral is left"}
		}
		reply(w, http.StatusOK, v, err)
	}))
}

// rebootView is the body of GET /v1/reboot: {"state":"none"} while nothing is pending.
func (s *Service) rebootView() any {
	ctl := s.rebootControl()
	if ctl == nil {
		return map[string]string{"state": reboot.StateNone}
	}
	v := ctl.View()
	if v.State == reboot.StateNone {
		return map[string]string{"state": reboot.StateNone}
	}
	return v
}

// hasSession reports whether uid owns a logind session of class user on the device. Which user it is stays unknown
// to the caller of Defer: only the fact counts.
func (s *Service) hasSession(ctx context.Context, uid int) bool {
	list, err := sessions.List(ctx, s.cfg.Sys.Loginctl)
	if err != nil {
		slog.WarnContext(ctx, "listing the sessions for a restart deferral failed", "error", err)
		return false
	}
	for _, se := range list {
		if se.UID == uid && se.Class == "user" {
			return true
		}
	}
	return false
}
