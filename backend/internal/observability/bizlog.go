package observability

import (
	"context"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"
)

var (
	bizLoggerOnce sync.Once
	bizLoggerInst *slog.Logger

	forbiddenLogKeys = map[string]struct{}{
		"password": {}, "token": {}, "secret": {}, "authorization": {}, "cookie": {},
		"prompt": {}, "output": {}, "transcript": {}, "audio": {}, "code": {},
		"source_code": {}, "dsn": {}, "api_key": {}, "private_key": {}, "signed_url": {},
	}
)

func defaultBizLogger() *slog.Logger {
	bizLoggerOnce.Do(func() {
		bizLoggerInst = NewBizLogger(os.Stdout)
	})
	return bizLoggerInst
}

// NewBizLogger constructs a structured JSON slog.Logger aligned with Alloy -> Loki.
func NewBizLogger(w io.Writer) *slog.Logger {
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))
}

func isForbiddenLogKey(key string) bool {
	lk := strings.ToLower(strings.TrimSpace(key))
	if _, blocked := forbiddenLogKeys[lk]; blocked {
		return true
	}
	for _, sub := range []string{"secret", "token", "password", "prompt", "transcript", "authorization"} {
		if strings.Contains(lk, sub) {
			return true
		}
	}
	return false
}

// LogBizEvent emits a unified structured JSON business event correlated with trace_id/span_id.
// Forbidden sensitive fields (passwords, tokens, prompts, transcripts, DSNs) are automatically dropped.
func LogBizEvent(ctx context.Context, logger *slog.Logger, level slog.Level, service, event string, fields map[string]any) {
	if logger == nil {
		logger = defaultBizLogger()
	}
	attrs := make([]any, 0, len(fields)*2+8)
	attrs = append(attrs, "service", service, "event", event)
	if tc, ok := HTTPTraceFromContext(ctx); ok {
		if tc.TraceID != "" {
			attrs = append(attrs, "trace_id", tc.TraceID)
		}
		if tc.SpanID != "" {
			attrs = append(attrs, "span_id", tc.SpanID)
		}
	}
	for k, v := range fields {
		if isForbiddenLogKey(k) {
			continue
		}
		attrs = append(attrs, k, v)
	}
	logger.Log(ctx, level, event, attrs...)
}
