package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/ahoo/cpa-plugin-privacyfilter/walker"
	"github.com/router-for-me/CLIProxyAPI/v7/sdk/pluginapi"
)

// Values planted in testdata/claude_code_auto_mode.json.
const (
	autoModeSecret  = "ghp_1234567890abcdefghij1234567890ab"
	autoModeEmail   = "alice.secret@example.com"
	autoModeToolUse = "toolu_01AutoModePwd0000000001"
)

func autoModeFixture(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile("testdata/claude_code_auto_mode.json")
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func decodeObject(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var value map[string]any
	if err := json.Unmarshal(raw, &value); err != nil {
		t.Fatalf("not a JSON object: %v", err)
	}
	return value
}

func pathValue(t *testing.T, value any, path ...any) any {
	t.Helper()
	for _, step := range path {
		switch key := step.(type) {
		case string:
			object, ok := value.(map[string]any)
			if !ok {
				t.Fatalf("path step %q: not an object", key)
			}
			value = object[key]
		case int:
			array, ok := value.([]any)
			if !ok || key >= len(array) {
				t.Fatalf("path step %d: not an array element", key)
			}
			value = array[key]
		}
	}
	return value
}

// TestClaudeCodeAutoModeTokenizeKeepsReviewAndHidesSecrets is the acceptance
// regression: with mode tokenize and on_error block, a Claude Code auto mode
// request passes inspection, its server-side review instructions reach the
// provider unchanged, and secrets in supported text fields are still replaced.
func TestClaudeCodeAutoModeTokenizeKeepsReviewAndHidesSecrets(t *testing.T) {
	p := newTokenizePlugin(t, "")
	if p.cfg.OnError != onErrorBlock {
		t.Fatalf("on_error = %q, want block", p.cfg.OnError)
	}
	// The same secret also appears in the conversation, so the classifier
	// context and the transcript must carry one consistent token.
	body := strings.Replace(autoModeFixture(t), `"run pwd"`, `"run pwd, token `+autoModeSecret+`"`, 1)
	original := decodeObject(t, []byte(body))
	upstream := sendRequest(t, p, "req-auto-mode", testTokenizeKeyA, "claude", body)
	if strings.Contains(string(upstream), autoModeSecret) || strings.Contains(string(upstream), autoModeEmail) {
		t.Fatal("a secret reached the provider body")
	}
	got := decodeObject(t, upstream)

	envToken := testTokenPattern.FindString(pathValue(t, got,
		"safeguards", 0, "classifier_context", "auto_mode", "environment", 0).(string))
	chatToken := testTokenPattern.FindString(pathValue(t, got, "messages", 0, "content", 1, "text").(string))
	if envToken == "" || envToken != chatToken {
		t.Fatal("classifier context and transcript do not share one token for the same secret")
	}
	if testTokenPattern.FindString(pathValue(t, got, "safeguards", 0, "classifier_context", "git_state", "branch").(string)) == "" {
		t.Fatal("email in git state was not tokenized")
	}

	// Review instructions and integrity-coupled fields arrive exactly as sent.
	for _, path := range [][]any{
		{"safeguards", 0, "type"},
		{"safeguards", 0, "classifier_context", "v"},
		{"safeguards", 0, "classifier_context", "permission_mode"},
		{"safeguards", 0, "classifier_context", "platform"},
		{"safeguards", 0, "classifier_context", "rules"},
		{"safeguards", 0, "classifier_context", "rule_roots"},
		{"safeguards", 0, "classifier_context", "trusted_directories"},
		{"safeguards", 0, "classifier_context", "prior_turn_context"},
		{"safeguards", 0, "classifier_context", "auto_mode", "allow"},
		{"safeguards", 0, "classifier_context", "auto_mode", "soft_deny"},
		{"messages", 1, "output_config"},
		{"messages", 2, "content", 0},
		{"messages", 2, "content", 1, "id"},
		{"messages", 3, "content", 0, "tool_use_id"},
		{"output_config"},
		{"context_management"},
		{"thinking"},
	} {
		if !reflect.DeepEqual(pathValue(t, got, path...), pathValue(t, original, path...)) {
			t.Errorf("value changed at %v", path)
		}
	}
	if pathValue(t, got, "safeguards", 0, "classifier_context", "prior_turn_context", 0, "tool_use_ids", 0) != autoModeToolUse {
		t.Fatal("prior turn tool-use ID changed")
	}

	// The response pairs verdicts with tool-use IDs; restoring tokens in the
	// tool input must leave both the IDs and safeguard_results untouched.
	t.Run("non-streaming response", func(t *testing.T) {
		const results = `"safeguard_results":[{"type":"dangerous_tool_use","status":{"type":"available","tool_uses":{"toolu_02Next":{"type":"evaluated","outcome":"not_flagged"}}}}]`
		response := `{"id":"msg_02","type":"message","role":"assistant","model":"claude-opus-5-5","content":[` +
			`{"type":"tool_use","id":"toolu_02Next","name":"Bash","input":{"command":"echo ` + envToken + `"}}],` +
			`"stop_reason":"tool_use","stop_sequence":null,"usage":{"input_tokens":10,"output_tokens":5},` + results + `}`
		out := restoreBody(t, p, "req-auto-mode", "claude", response)
		if !strings.Contains(out, results) {
			t.Fatal("safeguard_results bytes changed")
		}
		root := decodeObject(t, []byte(out))
		if pathValue(t, root, "content", 0, "id") != "toolu_02Next" {
			t.Fatal("tool-use ID changed")
		}
		if pathValue(t, root, "content", 0, "input", "command") != "echo "+autoModeSecret {
			t.Fatal("tool input was not restored")
		}
	})

	t.Run("streaming response", func(t *testing.T) {
		messageDelta := `{"type":"message_delta","delta":{"stop_reason":"tool_use","stop_sequence":null,` +
			`"safeguard_results":[{"type":"dangerous_tool_use","status":{"type":"available","tool_uses":{"toolu_03Next":{"type":"evaluated","outcome":"not_flagged"}}}}]},` +
			`"usage":{"output_tokens":5}}`
		arguments := `{"command":"echo ` + envToken + `"}`
		cut := len(arguments) - 7 // split inside the token
		events := []string{
			`{"type":"message_start","message":{"id":"msg_03","type":"message","role":"assistant","content":[],"model":"claude-opus-5-5","stop_reason":null,"usage":{"input_tokens":10,"output_tokens":1}}}`,
			`{"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":"","signature":""}}`,
			`{"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"EqQBCkYIBxgCKkDsig+/=="}}`,
			`{"type":"content_block_stop","index":0}`,
			`{"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"toolu_03Next","name":"Bash","input":{}}}`,
			`{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":` + jsonString(arguments[:cut]) + `}}`,
			`{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":` + jsonString(arguments[cut:]) + `}}`,
			`{"type":"content_block_stop","index":1}`,
			messageDelta,
			`{"type":"message_stop"}`,
		}
		chunks := make([][]byte, 0, len(events))
		for _, event := range events {
			var head struct {
				Type string `json:"type"`
			}
			_ = json.Unmarshal([]byte(event), &head)
			chunks = append(chunks, []byte(fmt.Sprintf("event: %s\ndata: %s\n\n", head.Type, event)))
		}
		delivered := runStream(t, p, "req-auto-mode", "claude", chunks)
		joined := string(joinChunks(delivered))
		if !strings.Contains(joined, messageDelta) {
			t.Fatal("message_delta with safeguard_results changed")
		}
		for _, exact := range []string{`"id":"toolu_03Next"`, `"signature":"EqQBCkYIBxgCKkDsig+/=="`} {
			if !strings.Contains(joined, exact) {
				t.Fatalf("stream lost %s", exact)
			}
		}
		var restored strings.Builder
		for _, event := range streamEvents(t, delivered) {
			if event["type"] != "content_block_delta" {
				continue
			}
			delta, _ := event["delta"].(map[string]any)
			if delta["type"] == "input_json_delta" {
				restored.WriteString(delta["partial_json"].(string))
			}
		}
		if restored.String() != `{"command":"echo `+autoModeSecret+`"}` {
			t.Fatal("streamed tool input was not restored exactly")
		}
	})
}

func joinChunks(chunks [][]byte) []byte {
	var out []byte
	for _, chunk := range chunks {
		out = append(out, chunk...)
	}
	return out
}

func TestClaudeCodeAutoModeRedactModeHidesClassifierSecrets(t *testing.T) {
	p := newTestPlugin(t)
	modified, findings, err := redactForTest(t, p, "claude", autoModeFixture(t))
	if err != nil {
		t.Fatalf("auto mode request failed inspection: %v", err)
	}
	if findings == 0 || modified == nil {
		t.Fatal("secrets in the classifier context were not detected")
	}
	if strings.Contains(string(modified), autoModeSecret) || strings.Contains(string(modified), autoModeEmail) {
		t.Fatal("a secret survived redaction")
	}
	got := decodeObject(t, modified)
	if pathValue(t, got, "safeguards", 0, "type") != "dangerous_tool_use" ||
		pathValue(t, got, "safeguards", 0, "classifier_context", "permission_mode") != "auto" {
		t.Fatal("review control values changed")
	}
}

func TestClaudeCodeWithoutAutoModeStillInspects(t *testing.T) {
	p := newTokenizePlugin(t, "")
	body := `{"model":"claude-opus-5-5","stream":false,"messages":[` +
		`{"role":"user","content":"mail ` + testSecretEmail + `"},` +
		`{"role":"system","output_config":{"effort":"medium"},"content":[{"type":"text","text":"reminder","cache_control":{"type":"ephemeral"}}]}]}`
	upstream := sendRequest(t, p, "req-plain", testTokenizeKeyA, "claude", body)
	if strings.Contains(string(upstream), testSecretEmail) {
		t.Fatal("email reached the provider")
	}
	if !strings.Contains(string(upstream), `"output_config":{"effort":"medium"}`) {
		t.Fatal("per-turn effort changed")
	}
}

// TestUnknownClaudeFieldStillBlocksWithSafeDiagnostics keeps the fail-closed
// policy: an unknown string-bearing field is rejected with 422, and the log
// fields identify protocol members without any request text or unknown key.
func TestUnknownClaudeFieldStillBlocksWithSafeDiagnostics(t *testing.T) {
	p := newTokenizePlugin(t, "")
	unknownKey := "ghp_" + strings.Repeat("k", 36)
	body := strings.Replace(autoModeFixture(t), `"v": 1,`,
		`"v": 1, "future_signal": {"note": "`+autoModeSecret+`"}, "`+unknownKey+`": "x",`, 1)
	resp, err := p.InterceptRequestAfterAuth(context.Background(), pluginapi.RequestInterceptRequest{
		RequestID: "req-unknown", SourceFormat: "claude", Model: "claude-opus-5-5", Body: []byte(body),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !resp.Terminate || resp.StatusCode != 422 {
		t.Fatalf("unknown field was not blocked: terminate=%t status=%d", resp.Terminate, resp.StatusCode)
	}
	_, sanitizeErr := p.sanitizeRequest(context.Background(), "claude", []byte(body))
	var unsupported *unsupportedRequestShapeError
	if !errors.As(sanitizeErr, &unsupported) {
		t.Fatalf("error = %v, want unsupported shape", sanitizeErr)
	}
	fields := failureLogFields("claude", sanitizeErr)
	logged := fmt.Sprint(fields)
	for _, forbidden := range []string{autoModeSecret, unknownKey, "future_signal", "note"} {
		if strings.Contains(logged, forbidden) {
			t.Fatalf("diagnostics leaked %q", forbidden)
		}
	}
	if fields["issue_reasons"] != "no_disposition=2" {
		t.Fatalf("issue_reasons = %v", fields["issue_reasons"])
	}
	wantFields := `$["safeguards"][*]["classifier_context"]["<redacted>"]["<redacted>"],` +
		`$["safeguards"][*]["classifier_context"]["<redacted>"]`
	if fields["issue_fields"] != wantFields {
		t.Fatalf("issue_fields = %v", fields["issue_fields"])
	}
}

// TestV040RejectionPathsAreNowNamed reproduces the paths reported against
// v0.4.0 and checks they are now accepted rather than logged as <redacted>.
func TestV040RejectionPathsAreNowNamed(t *testing.T) {
	err := newUnsupportedRequestShapeError(mustWalkClaudeForDiagnostics(t,
		`{"messages":[{"role":"user","content":"x","future":{"note":"y"}}],"safeguards":[{"type":"dangerous_tool_use","classifier_context":{"git_state":{"cwd":"/w"},"newkey":"z"}}]}`))
	fields := failureLogFields("claude", err)
	got, _ := fields["issue_fields"].(string)
	for _, want := range []string{
		`$["messages"][*]["<redacted>"]["<redacted>"]`,
		`$["safeguards"][*]["classifier_context"]["<redacted>"]`,
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("issue_fields %q missing %q", got, want)
		}
	}
	if strings.Contains(got, "git_state") {
		t.Fatal("a supported field was reported")
	}
}

func mustWalkClaudeForDiagnostics(t *testing.T, body string) *walker.Result {
	t.Helper()
	result, err := walker.Walk(context.Background(), "claude", []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if result.UnsupportedCount == 0 {
		t.Fatal("expected unsupported issues")
	}
	return result
}
