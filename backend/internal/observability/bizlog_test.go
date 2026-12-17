package observability

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
)

func TestLogBizEventInjectsTraceContextAndDropsSecrets(t *testing.T) {
	var buf bytes.Buffer
	logger := NewBizLogger(&buf)

	ctx := context.WithValue(context.Background(), httpSpanContextKey{}, HTTPTraceContext{
		TraceID: "4bf92f3577b34da6a3ce929d0e0e4736",
		SpanID:  "00f067aa0ba902b7",
	})
	LogBizEvent(ctx, logger, slog.LevelError, "praxis-control", "runtime.start.failed", map[string]any{
		"tenant_id":   "tenant_01",
		"runtime_id":  "runtime_01",
		"node_id":     "node_03",
		"stage":       "container_create",
		"error_code":  "IMAGE_PULL_TIMEOUT",
		"duration_ms": 30012,
		"attempt":     2,
		"retryable":   true,
		"password":    "MUST_NOT_APPEAR",
		"api_key":     "sk-secret-999",
		"prompt":      "USER_PROMPT_SECRET",
	})

	raw := buf.String()
	for _, secret := range []string{"MUST_NOT_APPEAR", "sk-secret-999", "USER_PROMPT_SECRET"} {
		if strings.Contains(raw, secret) {
			t.Fatalf("forbidden secret leaked into business log: %s", secret)
		}
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(raw)), &parsed); err != nil {
		t.Fatalf("invalid JSON business log: %v\nraw=%s", err, raw)
	}
	if parsed["service"] != "praxis-control" || parsed["event"] != "runtime.start.failed" || parsed["trace_id"] != "4bf92f3577b34da6a3ce929d0e0e4736" || parsed["runtime_id"] != "runtime_01" {
		t.Fatalf("missing required business log fields: %+v", parsed)
	}
}

func TestLogBizEventRedactsNestedAndErrorSecretsBeforeStdout(t *testing.T) {
	var buf bytes.Buffer
	logger := NewBizLogger(&buf)

	LogBizEvent(context.Background(), logger, slog.LevelError, "praxis-control", "db.connect.failed", map[string]any{
		"error_code": errors.New("dial failed postgres://admin:supersecret@db:5432/praxis with Bearer eyJhbGciOiJIUzI1NiJ9"),
		"nested": map[string]any{
			"safe_key":   "ok",
			"api_key":    "sk-nested-99999999",
			"detail_msg": "upstream rejected sk-inline-88888888",
		},
	})

	raw := buf.String()
	for _, secret := range []string{"supersecret", "eyJhbGciOiJIUzI1NiJ9", "sk-nested-99999999", "sk-inline-88888888"} {
		if strings.Contains(raw, secret) {
			t.Fatalf("source-side secret leaked into business log: %s\nraw=%s", secret, raw)
		}
	}
	if !strings.Contains(raw, "[REDACTED]") {
		t.Fatalf("expected [REDACTED] marker in sanitized log, got: %s", raw)
	}
}

func TestLogBizEventEnforcesASCIIOnlyLogs(t *testing.T) {
	var buf bytes.Buffer
	logger := NewBizLogger(&buf)

	LogBizEvent(context.Background(), logger, slog.LevelError, "praxis-console", "console.workflow.start_failed", map[string]any{
		"error_code": "\u4e2d\u6587\u9519\u8bef",
		"stage":      "engine_start \u5931\u8d25",
	})

	raw := buf.String()
	for _, r := range raw {
		if r > 127 {
			t.Fatalf("non-ASCII rune %q leaked into business log: %s", r, raw)
		}
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(raw)), &parsed); err != nil {
		t.Fatalf("invalid JSON business log: %v\nraw=%s", err, raw)
	}
	if parsed["error_code"] != "localized_error" {
		t.Fatalf("expected localized_error, got %v", parsed["error_code"])
	}
	if parsed["stage"] != "engine_start" {
		t.Fatalf("expected ASCII-stripped stage engine_start, got %v", parsed["stage"])
	}
}
