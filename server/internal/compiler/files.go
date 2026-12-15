package compiler

import (
	"unicode/utf8"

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
