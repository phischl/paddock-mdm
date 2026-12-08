package reboot

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"
)

// Inhibitor is one entry of logind's ListInhibitors (reply a(ssssuu)).
type Inhibitor struct {
	What string
	Who  string
	Why  string
	Mode string
	UID  uint32
	PID  uint32
}

// blocks reports whether i holds off a restart (plan M20 decision 8a): mode block or block-weak and shutdown among
// its colon-separated what. A delay inhibitor only delays the shutdown by logind's own bound, so it is ignored.
func (i Inhibitor) blocks() bool {
	return (i.Mode == "block" || i.Mode == "block-weak") && slices.Contains(strings.Split(i.What, ":"), "shutdown")
}

// blocking returns the first inhibitor of list that holds off a restart.
func blocking(list []Inhibitor) (Inhibitor, bool) {
	for _, i := range list {
		if i.blocks() {
			return i, true
		}
	}
	return Inhibitor{}, false
}

// listTimeout bounds the ListInhibitors call.
const listTimeout = 10 * time.Second

// ListInhibitors lists logind's inhibitors on the system bus (org.freedesktop.login1.Manager.ListInhibitors).
func ListInhibitors(ctx context.Context) ([]Inhibitor, error) {
	ctx, cancel := context.WithTimeout(ctx, listTimeout)
	defer cancel()
	conn, err := dbus.ConnectSystemBus(dbus.WithContext(ctx))
	if err != nil {
		return nil, fmt.Errorf("connect to the system bus: %w", err)
	}
	defer func() { _ = conn.Close() }()
	var list []Inhibitor
	err = conn.Object("org.freedesktop.login1", "/org/freedesktop/login1").
		CallWithContext(ctx, "org.freedesktop.login1.Manager.ListInhibitors", 0).Store(&list)
	if err != nil {
		return nil, fmt.Errorf("list the logind inhibitors: %w", err)
	}
	return list, nil
}
