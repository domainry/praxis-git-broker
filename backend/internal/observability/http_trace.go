package observability

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type httpSpanContextKey struct{}

// HTTPTraceContext carries the active W3C trace/span IDs on request contexts.
type HTTPTraceContext struct {
	TraceID string
	SpanID  string
}

type httpTenantSlotKey struct{}

// SetHTTPTraceTenantID records the authenticated tenant ID onto the active HTTP trace context.
func SetHTTPTraceTenantID(ctx context.Context, tenantID string) {
	if ctx == nil {
		return
	}
	if slot, ok := ctx.Value(httpTenantSlotKey{}).(*string); ok && slot != nil {
		trimmed := strings.TrimSpace(tenantID)
		if trimmed != "" && len(trimmed) <= 64 {
			*slot = trimmed
		}
	}
}

func extractVerifiedBearerTenantID(authHeader string) string {
	raw := strings.TrimSpace(authHeader)
	if len(raw) < 8 || !strings.EqualFold(raw[:7], "Bearer ") {
		return ""
	}
	tok := strings.TrimSpace(raw[7:])
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return ""
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var claims struct {
		TenantID string `json:"tenant_id"`
		TID      string `json:"tid"`
	}
	if json.Unmarshal(payload, &claims) != nil {
		return ""
	}
	tid := strings.TrimSpace(claims.TenantID)
	if tid == "" {
		tid = strings.TrimSpace(claims.TID)
	}
	if len(tid) > 64 {
		return ""
	}
	return tid
}

func HTTPTraceFromContext(ctx context.Context) (HTTPTraceContext, bool) {
	if ctx == nil {
		return HTTPTraceContext{}, false
	}
	v, ok := ctx.Value(httpSpanContextKey{}).(HTTPTraceContext)
	return v, ok
}

var (
	w3cTraceparentRe = regexp.MustCompile(`^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$`)
	zeroTrace32      = strings.Repeat("0", 32)
	zeroSpan16       = strings.Repeat("0", 16)
)

func parseW3CTraceparent(raw string) (traceID, parentSpanID string, ok bool) {
	m := w3cTraceparentRe.FindStringSubmatch(strings.TrimSpace(strings.ToLower(raw)))
	if len(m) != 4 || m[1] == zeroTrace32 || m[2] == zeroSpan16 {
		return "", "", false
	}
	return m[1], m[2], true
}

func randomHexBytes(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

type otlpHTTPSpan struct {
	TraceID      string
	SpanID       string
	ParentSpanID string
	Name         string
	StartTime    time.Time
	EndTime      time.Time
	Method       string
	Path         string
	StatusCode   int
	TenantID     string
}

type HTTPTracer struct {
	serviceName string
	environment string
	version     string
	endpoint    string
	client      *http.Client
	queue       chan otlpHTTPSpan
	exported    atomic.Int64
	dropped     atomic.Int64
	wg          sync.WaitGroup
	stopOnce    sync.Once
}

func NewHTTPTracer(serviceName, otlpEndpoint string) *HTTPTracer {
	env := strings.TrimSpace(os.Getenv("PRAXIS_ENV"))
	if env == "" {
		env = "local"
	}
	ver := strings.TrimSpace(os.Getenv("PRAXIS_VERSION"))
	if ver == "" {
		ver = "0.1.4"
	}
	t := &HTTPTracer{
		serviceName: serviceName,
		environment: env,
		version:     ver,
		endpoint:    strings.TrimRight(strings.TrimSpace(otlpEndpoint), "/"),
		client:      &http.Client{Timeout: 2 * time.Second},
		queue:       make(chan otlpHTTPSpan, 512),
	}
	if t.endpoint != "" {
		t.wg.Add(1)
		go t.drain()
	}
	return t
}

var (
	globalOTLPDropped      atomic.Int64
	globalOTLPExportFailed atomic.Int64
)

// WriteOTLPMetrics appends low-cardinality OpenMetrics counters for OTLP queue drops and export failures.
func WriteOTLPMetrics(buf *bytes.Buffer, service string) {
	if buf == nil {
		return
	}
	buf.WriteString("# HELP praxis_service_otlp_spans_dropped_total Total OTLP spans dropped due to full exporter queue.\n")
	buf.WriteString("# TYPE praxis_service_otlp_spans_dropped_total counter\n")
	buf.WriteString("praxis_service_otlp_spans_dropped_total{service=\"" + service + "\"} " + strconv.FormatInt(globalOTLPDropped.Load(), 10) + "\n")
	buf.WriteString("# HELP praxis_service_otlp_export_failed_total Total OTLP span export requests failed or rejected by collector.\n")
	buf.WriteString("# TYPE praxis_service_otlp_export_failed_total counter\n")
	buf.WriteString("praxis_service_otlp_export_failed_total{service=\"" + service + "\"} " + strconv.FormatInt(globalOTLPExportFailed.Load(), 10) + "\n")
}

func (t *HTTPTracer) ExportedCount() int64 { return t.exported.Load() }
func (t *HTTPTracer) DroppedCount() int64  { return t.dropped.Load() }

func (t *HTTPTracer) Close() {
	if t == nil {
		return
	}
	t.stopOnce.Do(func() {
		close(t.queue)
		t.wg.Wait()
	})
}

func (t *HTTPTracer) drain() {
	defer t.wg.Done()
	for sp := range t.queue {
		payload, err := t.encode(sp)
		if err != nil {
			t.dropped.Add(1)
			globalOTLPExportFailed.Add(1)
			continue
		}
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, t.endpoint+"/v1/traces", bytes.NewReader(payload))
		if err != nil {
			t.dropped.Add(1)
			globalOTLPExportFailed.Add(1)
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := t.client.Do(req)
		if err != nil {
			t.dropped.Add(1)
			globalOTLPExportFailed.Add(1)
			continue
		}
		_ = resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			t.exported.Add(1)
		} else {
			t.dropped.Add(1)
			globalOTLPExportFailed.Add(1)
		}
	}
}

func (t *HTTPTracer) encode(sp otlpHTTPSpan) ([]byte, error) {
	attr := func(k, v string) map[string]any {
		return map[string]any{"key": k, "value": map[string]any{"stringValue": v}}
	}
	attrs := []map[string]any{
		attr("http.request.method", sp.Method),
		attr("url.path", sp.Path),
		attr("http.response.status_code", strconv.Itoa(sp.StatusCode)),
	}
	if sp.TenantID != "" {
		attrs = append(attrs, attr("praxis.tenant_id", sp.TenantID))
	}
	statusCode := 0
	if sp.StatusCode >= 500 {
		statusCode = 2
	}
	spanObj := map[string]any{
		"traceId":           sp.TraceID,
		"spanId":            sp.SpanID,
		"name":              sp.Name,
		"kind":              2,
		"startTimeUnixNano": strconv.FormatInt(sp.StartTime.UTC().UnixNano(), 10),
		"endTimeUnixNano":   strconv.FormatInt(sp.EndTime.UTC().UnixNano(), 10),
		"attributes":        attrs,
		"status":            map[string]any{"code": statusCode},
	}
	if sp.ParentSpanID != "" {
		spanObj["parentSpanId"] = sp.ParentSpanID
	}
	doc := map[string]any{
		"resourceSpans": []map[string]any{
			{
				"resource": map[string]any{
					"attributes": []map[string]any{
						attr("service.name", t.serviceName),
						attr("deployment.environment", t.environment),
						attr("service.version", t.version),
					},
				},
				"scopeSpans": []map[string]any{
					{"spans": []map[string]any{spanObj}},
				},
			},
		},
	}
	return json.Marshal(doc)
}

func skipTracePath(p string) bool {
	switch p {
	case "/healthz", "/ready", "/live", "/metrics", "/console/metrics":
		return true
	default:
		return false
	}
}

func skipAccessBizLogPath(p string) bool {
	if skipTracePath(p) {
		return true
	}
	return p == "/v1/nodes/heartbeat" || strings.HasPrefix(p, "/praxis/modules/")
}

var (
	uuidSegRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	hexIDRe   = regexp.MustCompile(`^[0-9a-fA-F]{16,}$`)
	numIDRe   = regexp.MustCompile(`^[0-9]{4,}$`)
)

func normalizeRouteTemplate(rawPath string) string {
	if rawPath == "" || rawPath == "/" {
		return "/"
	}
	parts := strings.Split(rawPath, "/")
	for i, seg := range parts {
		if seg == "" {
			continue
		}
		if uuidSegRe.MatchString(seg) || hexIDRe.MatchString(seg) || numIDRe.MatchString(seg) ||
			strings.HasPrefix(seg, "rt_") || strings.HasPrefix(seg, "runtime_") ||
			strings.HasPrefix(seg, "cmd_") || strings.HasPrefix(seg, "usr_") ||
			strings.HasPrefix(seg, "tnt_") || strings.HasPrefix(seg, "node_") {
			parts[i] = ":id"
		}
	}
	return strings.Join(parts, "/")
}

type statusCaptureWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusCaptureWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusCaptureWriter) Flush() {
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (w *statusCaptureWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if hijacker, ok := w.ResponseWriter.(http.Hijacker); ok {
		return hijacker.Hijack()
	}
	return nil, nil, http.ErrNotSupported
}

func (w *statusCaptureWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

// WrapHTTP wraps any net/http handler with W3C traceparent propagation and fail-open OTLP span export.
func WrapHTTP(serviceName string, next http.Handler) http.Handler {
	return WrapHTTPWithTracer(NewHTTPTracer(serviceName, os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT")), next)
}

func WrapHTTPWithTracer(tracer *HTTPTracer, next http.Handler) http.Handler {
	if next == nil {
		return nil
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r == nil || r.URL == nil || skipTracePath(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		traceID, parentSpanID := "", ""
		if vals := r.Header.Values("Traceparent"); len(vals) == 1 {
			if tid, pid, ok := parseW3CTraceparent(vals[0]); ok {
				traceID, parentSpanID = tid, pid
			}
		}
		if traceID == "" {
			traceID = randomHexBytes(16)
		}
		spanID := randomHexBytes(8)
		tp := "00-" + traceID + "-" + spanID + "-01"
		w.Header().Set("Traceparent", tp)

		tenantSlot := new(string)
		ctx := context.WithValue(r.Context(), httpSpanContextKey{}, HTTPTraceContext{TraceID: traceID, SpanID: spanID})
		ctx = context.WithValue(ctx, httpTenantSlotKey{}, tenantSlot)
		req := r.WithContext(ctx)
		req.Header.Set("Traceparent", tp)

		rawPath := r.URL.Path
		cw := &statusCaptureWriter{ResponseWriter: w, status: http.StatusOK}
		started := time.Now().UTC()
		next.ServeHTTP(cw, req)
		durMs := time.Since(started).Milliseconds()
		routeTemplate := normalizeRouteTemplate(rawPath)

		if !skipAccessBizLogPath(r.URL.Path) {
			svcName := "praxis-service"
			if tracer != nil && tracer.serviceName != "" {
				svcName = tracer.serviceName
			}
			event := "http.request.completed"
			outcome := "ok"
			lvl := slog.LevelInfo
			errCode := ""
			if cw.status >= 400 {
				event = "http.request.failed"
				outcome = "failed"
				errCode = "http_" + strconv.Itoa(cw.status)
				lvl = slog.LevelWarn
				if cw.status >= 500 {
					lvl = slog.LevelError
				}
			}
			fields := map[string]any{
				"operation":   r.Method + " " + routeTemplate,
				"outcome":     outcome,
				"method":      r.Method,
				"path":        routeTemplate,
				"http_status": cw.status,
				"request_id":  strings.TrimSpace(r.Header.Get("X-Request-ID")),
				"duration_ms": durMs,
			}
			if errCode != "" {
				fields["error_code"] = errCode
			}
			LogBizEvent(req.Context(), nil, lvl, svcName, event, fields)
		}

		tenantID := strings.TrimSpace(*tenantSlot)
		if tenantID == "" && cw.status < 400 {
			tenantID = extractVerifiedBearerTenantID(r.Header.Get("Authorization"))
		}

		if len(tenantID) > 64 {
			tenantID = ""
		}

		if tracer != nil && tracer.endpoint != "" {
			sp := otlpHTTPSpan{
				TraceID:      traceID,
				SpanID:       spanID,
				ParentSpanID: parentSpanID,
				Name:         r.Method + " " + routeTemplate,
				StartTime:    started,
				EndTime:      time.Now().UTC(),
				Method:       r.Method,
				Path:         routeTemplate,
				StatusCode:   cw.status,
				TenantID:     tenantID,
			}
			select {
			case tracer.queue <- sp:
			default:
				dropped := tracer.dropped.Add(1)
				globalOTLPDropped.Add(1)
				if dropped == 1 || dropped%100 == 0 {
					LogBizEvent(req.Context(), nil, slog.LevelWarn, tracer.serviceName, "otlp.span.dropped", map[string]any{
						"span_name":     sp.Name,
						"dropped_total": dropped,
						"reason":        "exporter_queue_full",
					})
				}
			}
		}
	})
}
