package compiler

import (
	"unicode/utf8"

	"github.com/phischl/paddock-mdm/server/internal/buildinfo"
	"github.com/phischl/paddock-mdm/server/internal/domain/managedconfig"
)

// triggerAgent is the first agent release that applies file triggers, base64 content and files below the CA root
// (ADR 0062 decision 6, plan M22 decision 7). An older agent would refuse such a file or write it without its
// reaction, so it does not get it. A development build counts as current, as for approvalAgent, so development
// stacks and the device simulator get the files.
const triggerAgent = "0.1.0-alpha.13"

// gateFiles leaves out of e the files that an agent of version agent cannot apply (managedconfig.NeedsTriggerAgent)
// and returns one agent_too_old warning for each.
func gateFiles(e managedconfig.Effective, agent string) (managedconfig.Effective, []compileWarning) {
	if !buildinfo.OlderRelease(agent, triggerAgent) {
		return e, nil
	}
	var warnings []compileWarning
	kept := make([]managedconfig.File, 0, len(e.Files))
	for _, f := range e.Files {
		if !managedconfig.NeedsTriggerAgent(f) {
			kept = append(kept, f)
			continue
		}
		warnings = append(warnings, compileWarning{code: WarningAgentTooOld,
			params: map[string]any{"resource": warningResource("file:" + f.Path), "required_version": triggerAgent}})
	}
	e.Files = kept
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
