package compiler

import (
	"unicode/utf8"

	"github.com/phischl/paddock-mdm/pkg/policy"
	"github.com/phischl/paddock-mdm/server/internal/domain/managedconfig"
)

// gateFiles is managedconfig.GateFiles with one agent_too_old warning for each file it leaves out.
func gateFiles(e managedconfig.Effective, agent string) (managedconfig.Effective, []compileWarning) {
	e, omitted := managedconfig.GateFiles(e, agent)
	warnings := make([]compileWarning, 0, len(omitted))
	for _, f := range omitted {
		warnings = append(warnings, compileWarning{code: WarningAgentTooOld,
			params: map[string]any{"resource": warningResource("file:" + f.Path), "required_version": managedconfig.TriggerAgent}})
	}
	return e, warnings
}

// refuseUnits leaves out the managed units that fail policy.ValidateManagedUnit, with one unit_refused warning each: a
// unit stored before the check became stricter never reaches an agent, which would refuse it (plan M22 decision 72).
func refuseUnits(e managedconfig.Effective) (managedconfig.Effective, []compileWarning) {
	var warnings []compileWarning
	kept := make([]managedconfig.Unit, 0, len(e.Units))
	for _, u := range e.Units {
		if policy.ValidateManagedUnit(u.Unit) != nil {
			warnings = append(warnings, compileWarning{code: WarningUnitRefused, params: map[string]any{"unit": warningResource(u.Unit)}})
			continue
		}
		kept = append(kept, u)
	}
	e.Units = kept
	return e, warnings
}

// maxWarningResource bounds the resource ID in a warning's params: compile_warning.params holds at most 1024 bytes of
// JSON, and JSON may escape a byte of a path as six.
const maxWarningResource = 150

// warningResource is id cut to maxWarningResource bytes at a rune boundary, with "..." when cut.
func warningResource(id string) string {
	if len(id) <= maxWarningResource {
		return id
	}
	cut := maxWarningResource - 3
	for cut > 0 && !utf8.RuneStart(id[cut]) {
		cut--
	}
	return id[:cut] + "..."
}
