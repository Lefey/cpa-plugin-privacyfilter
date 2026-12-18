package walker

import "github.com/ahoo/cpa-plugin-privacyfilter/payload"

// Claude Code auto mode asks the Messages API to review dangerous tool use on
// the server (anthropic-beta dangerous-tool-use-2026-09-03). The request
// carries a top-level "safeguards" array whose dangerous_tool_use entry holds a
// classifier_context. That context is not control data only: besides the
// permission mode and platform, it copies the user's working directories,
// git state, permission rules and autoMode prose (which can quote credentials)
// into the request. The walker therefore separates three dispositions:
//
//   - control values the server keys its review on (entry type, version,
//     permission mode, platform) stay byte-exact;
//   - tool-use IDs that pair prior turns with tool_use blocks stay byte-exact;
//   - every other string is classifier data and is inspected like any other
//     model-visible text, so detection and tokenization still apply.
//
// Keys outside this vocabulary are not walked, so any string they carry has no
// disposition and the request is still rejected as unsupported.

const claudeSafeguardDangerousToolUse = "dangerous_tool_use"

// claudeSafeguardEnumValues lists the control values kept byte-exact. A value
// outside the list is inspected rather than trusted.
var claudeSafeguardEnumValues = map[string]map[string]struct{}{
	"permission_mode": setOf("default", "auto", "acceptEdits", "plan", "bypassPermissions", "dontAsk"),
	"platform": setOf(
		"aix", "android", "cygwin", "darwin", "freebsd", "haiku", "linux", "netbsd", "openbsd", "sunos", "win32",
	),
}

// claudeClassifierDataKeys are classifier_context members whose whole subtree
// is classifier input. Every string leaf is inspected; their keys are never
// interpreted as control data.
var claudeClassifierDataKeys = []string{
	"auto_mode", "chrome_navigation", "classifier_facts", "events", "git_state", "home_dir", "live_cwd",
	"mcp_allow_rules_exact", "rule_roots", "rules", "text_provenance", "trusted_directories", "user_identity",
}

// claudeClassifierProseKeys are data subtrees whose leaves are prose written by
// the user (autoMode environment/allow/deny descriptions).
var claudeClassifierProseKeys = map[string]struct{}{"auto_mode": {}}

func setOf(values ...string) map[string]struct{} {
	set := make(map[string]struct{}, len(values))
	for _, value := range values {
		set[value] = struct{}{}
	}
	return set
}

func walkClaudeSafeguards(c *collector, root *node) error {
	safeguards, present, err := c.field(root, "safeguards")
	if err != nil || !present || safeguards.kind == payload.KindNull {
		return err
	}
	if safeguards.kind == payload.KindObject {
		// Some Claude Code builds send the single entry without the array.
		return walkClaudeSafeguard(c, safeguards)
	}
	if safeguards.kind != payload.KindArray {
		return c.shape(safeguards, "array, object, or null", "safeguards")
	}
	for _, entry := range safeguards.array {
		if err = walkClaudeSafeguard(c, entry); err != nil {
			return err
		}
	}
	return nil
}

func walkClaudeSafeguard(c *collector, entry *node) error {
	if entry.kind != payload.KindObject {
		c.unsupported(entry, "safeguard entry is not an object")
		return nil
	}
	if err := c.unique(entry, "type", "classifier_context"); err != nil {
		return err
	}
	typeNode, ok, err := c.stringField(entry, "type", false)
	if err != nil {
		return err
	}
	if !ok {
		// An empty entry carries nothing to inspect; anything else needs a type.
		if len(entry.object) != 0 {
			c.unsupported(entry, "safeguard entry has no type")
		}
		return nil
	}
	if typeNode.token.Value != claudeSafeguardDangerousToolUse {
		c.unsupportedValue(entry, "unknown safeguard type ", typeNode.token.Value)
		return nil
	}
	if err = c.markOpaque(typeNode); err != nil {
		return err
	}
	context, present, err := c.field(entry, "classifier_context")
	if err != nil || !present || context.kind == payload.KindNull {
		return err
	}
	if context.kind != payload.KindObject {
		return c.shape(context, "object or null", "classifier_context")
	}
	return walkClaudeClassifierContext(c, context, true)
}

// walkClaudeClassifierContext walks one classifier context. prior_turn_context
// entries carry a nested context of the same schema, which may not nest again.
func walkClaudeClassifierContext(c *collector, context *node, top bool) error {
	if err := c.unique(context, "v", "permission_mode", "platform", "prior_turn_context"); err != nil {
		return err
	}
	if err := c.unique(context, claudeClassifierDataKeys...); err != nil {
		return err
	}
	version, present, err := c.field(context, "v")
	if err != nil {
		return err
	}
	if present && version.kind != payload.KindNumber {
		return c.shape(version, "number", "classifier_context version")
	}
	for _, key := range []string{"permission_mode", "platform"} {
		if err = c.enumOrInspectField(context, key, claudeSafeguardEnumValues[key]); err != nil {
			return err
		}
	}
	for _, key := range claudeClassifierDataKeys {
		value, present, fieldErr := c.field(context, key)
		if fieldErr != nil {
			return fieldErr
		}
		if !present {
			continue
		}
		kind := TargetKindJSONValue
		if _, prose := claudeClassifierProseKeys[key]; prose {
			kind = TargetKindNaturalText
		}
		if err = c.walkStringValues(value, ScopeSystem, kind); err != nil {
			return err
		}
	}
	if !top {
		return nil
	}
	turns, present, err := c.field(context, "prior_turn_context")
	if err != nil || !present || turns.kind == payload.KindNull {
		return err
	}
	if turns.kind != payload.KindArray {
		return c.shape(turns, "array or null", "prior_turn_context")
	}
	for _, turn := range turns.array {
		if turn.kind != payload.KindObject {
			c.unsupported(turn, "prior turn context is not an object")
			continue
		}
		if err = c.unique(turn, "context", "tool_use_ids"); err != nil {
			return err
		}
		if err = c.markOpaqueStringArrayField(turn, "tool_use_ids", false, true); err != nil {
			return err
		}
		nested, present, fieldErr := c.field(turn, "context")
		if fieldErr != nil {
			return fieldErr
		}
		if !present || nested.kind == payload.KindNull {
			continue
		}
		if nested.kind != payload.KindObject {
			return c.shape(nested, "object or null", "prior turn context")
		}
		if err = walkClaudeClassifierContext(c, nested, false); err != nil {
			return err
		}
	}
	return nil
}

// enumOrInspectField keeps a known control value byte-exact and inspects any
// other string, so an unexpected value cannot carry text past detection.
func (c *collector) enumOrInspectField(object *node, key string, allowed map[string]struct{}) error {
	value, present, err := c.field(object, key)
	if err != nil || !present || value.kind == payload.KindNull {
		return err
	}
	if value.kind != payload.KindString {
		return c.shape(value, "string or null", key)
	}
	if _, known := allowed[value.token.Value]; known {
		return c.markOpaque(value)
	}
	return c.add(value, ScopeSystem, TargetKindJSONValue, MutabilityDirect)
}
