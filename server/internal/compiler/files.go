package compiler

import (
	"slices"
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

// refuseTriggers leaves out the file triggers that fail policy.ValidateTrigger and keeps the file with its remaining
// triggers in stored order, with one trigger_refused warning each: a trigger stored before the check became stricter
// would make the agent refuse the whole file resource, and leaving the file out would make the agent delete a valid
// deployed file (plan M22 decision 123). It never writes to e.Files or a File.Triggers of its input: both back the
// definitions that every device of the compile shares.
func refuseTriggers(e managedconfig.Effective) (managedconfig.Effective, []compileWarning) {
	var warnings []compileWarning
	var files []managedconfig.File
	for i, f := range e.Files {
		kept := make([]string, 0, len(f.Triggers))
		for _, t := range f.Triggers {
			if policy.ValidateTrigger(t) == nil {
				kept = append(kept, t)
				continue
			}
			warnings = append(warnings, compileWarning{code: WarningTriggerRefused, params: map[string]any{
				"resource": cutWarningValue("file:"+f.Path, maxWarningTriggerResource),
				"trigger":  cutWarningValue(t, maxWarningTrigger)}})
		}
		if len(kept) == len(f.Triggers) {
			continue
		}
		if files == nil {
			files = slices.Clone(e.Files)
		}
		if len(kept) == 0 {
			kept = nil
		}
		files[i].Triggers = kept
	}
	if files != nil {
		e.Files = files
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

// maxWarningTriggerResource and maxWarningTrigger bound the two free values of a trigger_refused warning, smaller than
// maxWarningResource because both share the 1024 bytes of compile_warning.params (plan M22 decision 123).
const (
	maxWarningTriggerResource = 100
	maxWarningTrigger         = 64
)

// warningResource is id cut to maxWarningResource bytes at a rune boundary, with "..." when cut.
func warningResource(id string) string {
	return cutWarningValue(id, maxWarningResource)
}

// cutWarningValue is s cut to max bytes at a rune boundary, with "..." when cut.
func cutWarningValue(s string, max int) string {
	if len(s) <= max {
		return s
	}
	cut := max - 3
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}
