package compiler

import (
	"unicode/utf8"

	"github.com/phischl/paddock-mdm/server/internal/domain/managedconfig"
)

// deliverable is managedconfig.Deliverable with its warnings in the order of its steps: one agent_too_old per gated
// file, one trigger_refused per left-out trigger (plan M22 decision 123) and one unit_refused per left-out unit (plan
// M22 decision 72).
func deliverable(e managedconfig.Effective, agent string) (managedconfig.Effective, []compileWarning) {
	e, o := managedconfig.Deliverable(e, agent)
	warnings := make([]compileWarning, 0, len(o.TooOld)+len(o.Triggers)+len(o.Units))
	for _, f := range o.TooOld {
		warnings = append(warnings, compileWarning{code: WarningAgentTooOld,
			params: map[string]any{"resource": warningResource("file:" + f.Path), "required_version": managedconfig.TriggerAgent}})
	}
	for _, t := range o.Triggers {
		warnings = append(warnings, compileWarning{code: WarningTriggerRefused, params: map[string]any{
			"resource": cutWarningValue("file:"+t.Path, maxWarningTriggerResource),
			"trigger":  cutWarningValue(t.Trigger, maxWarningTrigger)}})
	}
	for _, u := range o.Units {
		warnings = append(warnings, compileWarning{code: WarningUnitRefused, params: map[string]any{"unit": warningResource(u.Unit)}})
	}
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
