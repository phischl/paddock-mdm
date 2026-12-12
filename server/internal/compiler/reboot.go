package compiler

import (
	"context"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/pkg/bundle"
	"github.com/phischl/paddock-mdm/server/internal/adapters/postgres/pgstore"
	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/buildinfo"
	"github.com/phischl/paddock-mdm/server/internal/domain/reboot"
)

// rebootAgent is the first agent release that reads the reboot section (ADR 0058 decision 2, plan M20 decision 3.1).
// An older agent gets no section and behaves as before. A development build counts as current, as for approvalAgent,
// so development stacks and the device simulator get the section.
const rebootAgent = "0.1.0-alpha.12"

// orgReboot is the organization's reboot settings and the overrides of its device groups, loaded once per compile
// round.
type orgReboot struct {
	settings reboot.Settings
	groups   map[uuid.UUID]reboot.Settings
}

// loadReboot returns the reboot settings and the group overrides of the context's organization.
func loadReboot(ctx context.Context, q *pgstore.Queries) (*orgReboot, error) {
	s, err := app.LoadRebootSettings(ctx, q)
	if err != nil {
		return nil, err
	}
	rows, err := q.ListAllDeviceGroupRebootPolicies(ctx)
	if err != nil {
		return nil, err
	}
	groups := make(map[uuid.UUID]reboot.Settings, len(rows))
	for _, r := range rows {
		groups[r.DeviceGroupID] = app.RebootOf(r)
	}
	return &orgReboot{settings: s.Settings, groups: groups}, nil
}

// section returns the reboot section of a device in groups running agent, nil when the agent predates the section or
// the resolved mode is off. windows are the device's maintenance windows, the slice of software.windows.
func (o *orgReboot) section(groups []uuid.UUID, agent string, windows []bundle.SoftwareWindow) *bundle.Reboot {
	if o == nil || buildinfo.OlderRelease(agent, rebootAgent) {
		return nil
	}
	var overrides []reboot.Settings
	for _, g := range groups {
		if s, ok := o.groups[g]; ok {
			overrides = append(overrides, s)
		}
	}
	resolved := reboot.Resolve(o.settings, overrides)
	if resolved.Mode == reboot.ModeOff {
		return nil
	}
	section := resolved.Section(windows)
	return &section
}
