package walker_test

import (
	"os"
	"strings"
	"testing"

	"github.com/ahoo/cpa-plugin-privacyfilter/walker"
)

func loadAutoModeFixture(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile("../testdata/claude_code_auto_mode.json")
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func targetPaths(result *walker.Result) map[string]walker.Target {
	paths := make(map[string]walker.Target, len(result.Targets))
	for _, target := range result.Targets {
		paths[target.Path.String()] = target
	}
	return paths
}

// TestClaudeCodeAutoModeRequestIsInspectable is the regression for the
// v0.4.0 unsupported_shape rejection: the server-side review request of
// Claude Code auto mode must walk without unsupported issues.
func TestClaudeCodeAutoModeRequestIsInspectable(t *testing.T) {
	result := mustWalk(t, "claude", loadAutoModeFixture(t))
	if result.UnsupportedCount != 0 {
		for _, issue := range result.Unsupported {
			t.Errorf("unsupported %s (%s)", issue.Path, issue.Reason)
		}
		t.Fatalf("auto mode request has %d unsupported issues", result.UnsupportedCount)
	}
	paths := targetPaths(result)
	const cc = `$["safeguards"][0]["classifier_context"]`
	// Classifier data is inspected like any other model-visible text.
	for path, kind := range map[string]walker.TargetKind{
		cc + `["auto_mode"]["environment"][0]`:                             walker.TargetKindNaturalText,
		cc + `["auto_mode"]["allow"][0]`:                                   walker.TargetKindNaturalText,
		cc + `["git_state"]["branch"]`:                                     walker.TargetKindJSONValue,
		cc + `["git_state"]["cwd"]`:                                        walker.TargetKindJSONValue,
		cc + `["git_state"]["visibility"]["remotes"][0]["remote"]`:         walker.TargetKindJSONValue,
		cc + `["home_dir"]`:                                                walker.TargetKindJSONValue,
		cc + `["user_identity"]`:                                           walker.TargetKindJSONValue,
		cc + `["rule_roots"]["userSettings"]`:                              walker.TargetKindJSONValue,
		cc + `["rules"]["deny"][0]["rule"]`:                                walker.TargetKindJSONValue,
		cc + `["trusted_directories"]["primary"]["resolved"][0]`:           walker.TargetKindJSONValue,
		cc + `["classifier_facts"]["bashPrescreenRetry"]`:                  walker.TargetKindJSONValue,
		cc + `["text_provenance"]["unknown"]`:                              walker.TargetKindJSONValue,
		cc + `["prior_turn_context"][0]["context"]["git_state"]["branch"]`: walker.TargetKindJSONValue,
		cc + `["prior_turn_context"][0]["context"]["live_cwd"]`:            walker.TargetKindJSONValue,
		`$["messages"][3]["content"][0]["content"]`:                        walker.TargetKindToolOutput,
		`$["messages"][2]["content"][1]["input"]["command"]`:               walker.TargetKindJSONValue,
		`$["messages"][1]["content"][0]["text"]`:                           walker.TargetKindNaturalText,
	} {
		target, ok := paths[path]
		if !ok {
			t.Errorf("not inspected: %s", path)
			continue
		}
		if target.Kind != kind {
			t.Errorf("%s kind = %s, want %s", path, target.Kind, kind)
		}
	}
	// Control values and integrity-coupled identifiers stay byte-exact.
	for _, path := range []string{
		`$["safeguards"][0]["type"]`,
		cc + `["permission_mode"]`,
		cc + `["platform"]`,
		cc + `["prior_turn_context"][0]["context"]["platform"]`,
		cc + `["prior_turn_context"][0]["tool_use_ids"][0]`,
		`$["messages"][1]["output_config"]["effort"]`,
		`$["messages"][2]["content"][0]["thinking"]`,
		`$["messages"][2]["content"][0]["signature"]`,
		`$["messages"][2]["content"][1]["id"]`,
		`$["messages"][3]["content"][0]["tool_use_id"]`,
	} {
		if _, targeted := paths[path]; targeted {
			t.Errorf("control or integrity value targeted: %s", path)
		}
	}
	assertValuesNotTargeted(t, result, "dangerous_tool_use", "auto", "linux", "medium",
		"toolu_01AutoModePwd0000000001", "EqQBCkYIBxgCKkDsig+/==")
}

func TestPlainClaudeCodeRequestIsInspectable(t *testing.T) {
	// Claude Code outside auto mode: no safeguards, but per-turn effort on a
	// mid-conversation system entry and a message-level cache marker.
	body := `{"model":"claude-opus-5-5","messages":[
		{"role":"user","content":"hello"},
		{"role":"system","output_config":{"effort":"high"},"cache_control":{"type":"ephemeral"},"content":"reminder"},
		{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_9","content":[{"type":"tool_reference","tool_name":"WebFetch"}]}]}
	],"output_config":{"effort":"high"},"stream":false}`
	result := mustWalk(t, "claude", body)
	if result.UnsupportedCount != 0 {
		t.Fatalf("plain request has %d unsupported issues", result.UnsupportedCount)
	}
	assertValuesNotTargeted(t, result, "high", "ephemeral", "toolu_9", "WebFetch")
	if _, ok := targetPaths(result)[`$["messages"][1]["content"]`]; !ok {
		t.Fatal("system entry text was not inspected")
	}
}

func TestNewerClaudeCodeShapesAreInspectable(t *testing.T) {
	// Shapes Claude Code 2.3.x sends (inline tool changes, clear_at, timing,
	// threads, diagnostics, global cache scope, single-object safeguards).
	body := `{"model":"claude-opus-5-5","max_tokens":1024,
		"messages":[
			{"role":"user","content":[{"type":"text","text":"say ok"}],"output_config":{"timing":{"now":"2026-09-23T00:00:00Z"}}},
			{"role":"system","clear_at":"next_user_message","content":[
				{"type":"text","text":"tools changed"},
				{"type":"tool_addition","tool":{"type":"tool_definition","definition":{"name":"mcp__docs__guide","description":"Docs guide","input_schema":{"type":"object"}}}},
				{"type":"tool_addition","tool":{"type":"mcp_tool_reference","server_name":"docs","name":"read_file"}},
				{"type":"tool_removal","tool":{"type":"mcp_toolset_reference","server_name":"docs"}},
				{"type":"tool_removal","tool":"read_file"}
			]}
		],
		"system":[{"type":"text","text":"prompt","cache_control":{"type":"ephemeral","ttl":"1h","scope":"global"}}],
		"tools":[{"type":"advisor_20260301","name":"advisor","model":"claude-opus-5-5","defer_loading":true}],
		"safeguards":{"type":"dangerous_tool_use"},
		"thread":{"type":"continue","previous_message_id":"msg_01Thread"},
		"diagnostics":{"previous_message_id":null}}`
	result := mustWalk(t, "claude", body)
	if result.UnsupportedCount != 0 {
		for _, issue := range result.Unsupported {
			t.Errorf("unsupported %s (%s)", issue.Path, issue.Reason)
		}
		t.Fatal("newer Claude Code shapes are rejected")
	}
	paths := targetPaths(result)
	for _, path := range []string{
		`$["messages"][1]["content"][1]["tool"]["definition"]["description"]`,
		`$["messages"][0]["output_config"]["timing"]["now"]`,
	} {
		if _, ok := paths[path]; !ok {
			t.Errorf("not inspected: %s", path)
		}
	}
	assertValuesNotTargeted(t, result, "next_user_message", "mcp__docs__guide", "read_file", "docs",
		"global", "msg_01Thread", "advisor_20260301", "claude-opus-5-5")
}

func TestUnexpectedControlValuesAreInspectedNotTrusted(t *testing.T) {
	body := `{"messages":[{"role":"system","output_config":{"effort":"ghp_unexpected"},"content":"x"}],
		"safeguards":[{"type":"dangerous_tool_use","classifier_context":{"permission_mode":"ghp_mode","platform":"ghp_platform"}}]}`
	result := mustWalk(t, "claude", body)
	if result.UnsupportedCount != 0 {
		t.Fatalf("unsupported = %d", result.UnsupportedCount)
	}
	inspected := map[string]bool{}
	for _, target := range result.Targets {
		inspected[target.Token.Value] = true
	}
	for _, value := range []string{"ghp_unexpected", "ghp_mode", "ghp_platform"} {
		if !inspected[value] {
			t.Errorf("unexpected control value %q was not inspected", value)
		}
	}
}

func TestUnknownClaudeStructuresStillFailClosed(t *testing.T) {
	const ok = `"messages":[{"role":"user","content":"hi"}]`
	tests := []struct {
		name   string
		body   string
		reason walker.UnsupportedReason
	}{
		{"unknown root field", `{` + ok + `,"future_field":{"note":"text"}}`, walker.UnsupportedNoDisposition},
		{"unknown safeguard type", `{` + ok + `,"safeguards":[{"type":"future_check","classifier_context":{"note":"text"}}]}`, walker.UnsupportedUnknownType},
		{"safeguard without type", `{` + ok + `,"safeguards":[{"classifier_context":{"v":1}}]}`, walker.UnsupportedNotAdmitted},
		{"safeguard entry not object", `{` + ok + `,"safeguards":["dangerous_tool_use"]}`, walker.UnsupportedNotAdmitted},
		{"unknown safeguard member", `{` + ok + `,"safeguards":[{"type":"dangerous_tool_use","note":"text"}]}`, walker.UnsupportedNoDisposition},
		{"unknown classifier key", `{` + ok + `,"safeguards":[{"type":"dangerous_tool_use","classifier_context":{"v":1,"future":{"deep":["text"]}}}]}`, walker.UnsupportedNoDisposition},
		{"string in boolean slot", `{` + ok + `,"safeguards":[{"type":"dangerous_tool_use","classifier_context":{"restricted":"text"}}]}`, walker.UnsupportedNoDisposition},
		{"prior turn unknown member", `{` + ok + `,"safeguards":[{"type":"dangerous_tool_use","classifier_context":{"prior_turn_context":[{"note":"text"}]}}]}`, walker.UnsupportedNoDisposition},
		{"prior turn nested again", `{` + ok + `,"safeguards":[{"type":"dangerous_tool_use","classifier_context":{"prior_turn_context":[{"context":{"prior_turn_context":[{"tool_use_ids":["toolu_1"]}]}}]}}]}`, walker.UnsupportedNoDisposition},
		{"unknown message member", `{"messages":[{"role":"user","content":"hi","future":"text"}]}`, walker.UnsupportedNoDisposition},
		{"unknown output_config member", `{"messages":[{"role":"system","content":"hi","output_config":{"effort":"low","format":"text"}}]}`, walker.UnsupportedNoDisposition},
		{"unknown timing member", `{"messages":[{"role":"user","content":"hi","output_config":{"timing":{"zone":"text"}}}]}`, walker.UnsupportedNoDisposition},
		{"unknown cache_control member", `{"messages":[{"role":"user","content":"hi","cache_control":{"type":"ephemeral","note":"text"}}]}`, walker.UnsupportedNoDisposition},
		{"unknown tool change type", `{"messages":[{"role":"system","content":[{"type":"tool_addition","tool":{"type":"future_ref","name":"x"}}]}]}`, walker.UnsupportedUnknownType},
		{"unknown thread type", `{` + ok + `,"thread":{"type":"fork","previous_message_id":"msg_1"}}`, walker.UnsupportedUnknownType},
		{"unknown diagnostics member", `{` + ok + `,"diagnostics":{"caller_custom_key":"val123"}}`, walker.UnsupportedNoDisposition},
		{"unknown tool reference member", `{"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"t","content":[{"type":"tool_reference","tool_name":"x","note":"text"}]}]}]}`, walker.UnsupportedNoDisposition},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			result := mustWalk(t, "claude", testCase.body)
			if result.UnsupportedCount == 0 {
				t.Fatal("unknown structure was accepted")
			}
			found := false
			for _, issue := range result.Unsupported {
				if issue.Reason == testCase.reason {
					found = true
				}
			}
			if !found {
				t.Fatalf("no issue with reason %s", testCase.reason)
			}
		})
	}
}

func TestSafeguardShapeErrorsFailClosed(t *testing.T) {
	for name, body := range map[string]string{
		"safeguards scalar":    `{"messages":[],"safeguards":"dangerous_tool_use"}`,
		"context not object":   `{"messages":[],"safeguards":[{"type":"dangerous_tool_use","classifier_context":"auto"}]}`,
		"version not number":   `{"messages":[],"safeguards":[{"type":"dangerous_tool_use","classifier_context":{"v":"1"}}]}`,
		"tool ids not strings": `{"messages":[],"safeguards":[{"type":"dangerous_tool_use","classifier_context":{"prior_turn_context":[{"tool_use_ids":[{"id":"x"}]}]}}]}`,
		"duplicate safeguards": `{"messages":[],"safeguards":[],"safeguards":[]}`,
		"duplicate context":    `{"messages":[],"safeguards":[{"type":"dangerous_tool_use","classifier_context":{},"classifier_context":{}}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := walker.Walk(t.Context(), "claude", []byte(body)); err == nil {
				t.Fatal("malformed safeguards were accepted")
			}
		})
	}
}

func TestUnsupportedDetailNeverCarriesReasonText(t *testing.T) {
	result := mustWalk(t, "claude", `{"messages":[],"safeguards":[{"type":"secret-type-value"}]}`)
	if result.UnsupportedCount != 1 {
		t.Fatalf("unsupported = %d", result.UnsupportedCount)
	}
	if strings.Contains(string(result.Unsupported[0].Reason), "secret") {
		t.Fatal("reason category carries request text")
	}
}
