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

func sanitizeASCIIString(key, s string) string {
	hasNonASCII := false
	for _, r := range s {
		if r > 126 || (r < 32 && r != '\t') {
			hasNonASCII = true
			break
		}
	}
	if !hasNonASCII {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	lastSpace := false
	for _, r := range s {
		if r >= 32 && r <= 126 {
			if r == ' ' {
				if !lastSpace {
					b.WriteByte(' ')
					lastSpace = true
				}
			} else {
				b.WriteRune(r)
				lastSpace = false
			}
		} else if !lastSpace {
			b.WriteByte(' ')
			lastSpace = true
		}
	}
	cleaned := strings.TrimSpace(b.String())
	if cleaned != "" {
		return cleaned
	}
	lk := strings.ToLower(key)
	if strings.Contains(lk, "error") || strings.Contains(lk, "reason") {
		return "localized_error"
	}
	return "non_ascii_redacted"
}

func sanitizeLogValue(key string, val any) any {
	switch v := val.(type) {
	case string:
		return sanitizeASCIIString(key, v)
	case error:
		if v == nil {
			return ""
		}
		return sanitizeASCIIString(key, v.Error())
	default:
		return val
	}
}

// LogBizEvent emits a unified structured JSON business event correlated with trace_id/span_id.
// Forbidden sensitive fields are dropped and non-ASCII/localized strings are normalized to English ASCII.
func LogBizEvent(ctx context.Context, logger *slog.Logger, level slog.Level, service, event string, fields map[string]any) {
	if logger == nil {
		logger = defaultBizLogger()
	}
	cleanService := sanitizeASCIIString("service", service)
	cleanEvent := sanitizeASCIIString("event", event)
	attrs := make([]any, 0, len(fields)*2+8)
	attrs = append(attrs, "service", cleanService, "event", cleanEvent)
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
		attrs = append(attrs, k, sanitizeLogValue(k, v))
	}
	logger.Log(ctx, level, cleanEvent, attrs...)
}
