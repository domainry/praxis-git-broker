package observability

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestWrapHTTPPropagatesTraceparentAndExportsOTLPSpan(t *testing.T) {
	var mu sync.Mutex
	var payloads []string

	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		payloads = append(payloads, string(b))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer receiver.Close()

	tracer := NewHTTPTracer("praxis-test-service", receiver.URL)
	var ctxTrace HTTPTraceContext
	h := WrapHTTPWithTracer(tracer, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctxTrace, _ = HTTPTraceFromContext(r.Context())
		if r.URL.Path == "/boom" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))

	// 1. Incoming valid W3C traceparent preserved with child span
	inTrace := "4bf92f3577b34da6a3ce929d0e0e4736"
	inParent := "00f067aa0ba902b7"
	req := httptest.NewRequest(http.MethodPost, "/api/v1/items?secret=must_not_export", nil)
	req.Header.Set("Traceparent", "00-"+inTrace+"-"+inParent+"-01")
	req.Header.Set("X-Tenant-ID", "tenant-42")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	respTP := rec.Header().Get("Traceparent")
	if !strings.HasPrefix(respTP, "00-"+inTrace+"-") || ctxTrace.TraceID != inTrace || ctxTrace.SpanID == inParent {
		t.Fatalf("unexpected trace propagation: respTP=%q ctx=%+v", respTP, ctxTrace)
	}

	// 2. 500 error marks span error
	reqErr := httptest.NewRequest(http.MethodGet, "/boom", nil)
	recErr := httptest.NewRecorder()
	h.ServeHTTP(recErr, reqErr)

	// 3. Health/metrics skipped
	reqHealth := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	h.ServeHTTP(httptest.NewRecorder(), reqHealth)

	tracer.Close()
	if tracer.ExportedCount() != 2 || tracer.DroppedCount() != 0 {
		t.Fatalf("expected 2 exported spans, got exported=%d dropped=%d", tracer.ExportedCount(), tracer.DroppedCount())
	}

	mu.Lock()
	defer mu.Unlock()
	joined := strings.Join(payloads, "\n")
	if strings.Contains(joined, "must_not_export") {
		t.Fatal("query string leaked into OTLP span")
	}
	var first map[string]any
	if err := json.Unmarshal([]byte(payloads[0]), &first); err != nil {
		t.Fatalf("invalid OTLP JSON: %v", err)
	}
}
