package compiler

import (
	"context"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/pkg/bundle"
	"github.com/phischl/paddock-mdm/server/internal/adapters/postgres/pgstore"
	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/buildinfo"
	"github.com/phischl/paddock-mdm/server/internal/domain/desktop"
)

// desktopAgent is the first agent release that reads the desktop section (ADR 0062 decision 6, plan M22 decision 38).
// An older agent gets no section and behaves as before. A development build counts as current, as for rebootAgent,
// so development stacks and the device simulator get the section.
const desktopAgent = "0.1.0-alpha.13"

// orgDesktop is the organization's desktop settings and the overrides of its device groups, loaded once per compile
// round.
type orgDesktop struct {
	settings desktop.Settings
	groups   map[uuid.UUID]desktop.Settings
}

// loadDesktop returns the desktop settings and the group overrides of the context's organization.
func loadDesktop(ctx context.Context, q *pgstore.Queries) (*orgDesktop, error) {
	s, err := app.LoadDesktopSettings(ctx, q)
	if err != nil {
		return nil, err
	}
	rows, err := q.ListAllDeviceGroupDesktopPolicies(ctx)
	if err != nil {
		return nil, err
	}
	groups := make(map[uuid.UUID]desktop.Settings, len(rows))
	for _, r := range rows {
		groups[r.DeviceGroupID] = app.DesktopOf(r)
	}
	return &orgDesktop{settings: s.Settings, groups: groups}, nil
}

// section returns the desktop section of a device in groups running agent, nil when the agent predates the section
// or no applicable row is enabled.
func (o *orgDesktop) section(groups []uuid.UUID, agent string) *bundle.Desktop {
	if o == nil || buildinfo.OlderRelease(agent, desktopAgent) {
		return nil
	}
	return o.resolve(groups)
}

// tooOld is the agent_too_old warning of an agent that predates the section while a policy applies to the device, nil
// otherwise (plan M22 decision 104).
func (o *orgDesktop) tooOld(groups []uuid.UUID, agent string) []compileWarning {
	if o == nil || !buildinfo.OlderRelease(agent, desktopAgent) || o.resolve(groups) == nil {
		return nil
	}
	return []compileWarning{{code: WarningAgentTooOld, params: map[string]any{"resource": "desktop", "required_version": desktopAgent}}}
}

func (o *orgDesktop) resolve(groups []uuid.UUID) *bundle.Desktop {
	var overrides []desktop.Settings
	for _, g := range groups {
		if s, ok := o.groups[g]; ok {
			overrides = append(overrides, s)
		}
	}
	return desktop.Resolve(o.settings, overrides)
}
