package httpapi

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/domainry/praxis-git-broker/internal/observability"
)

type Dependencies struct {
	GitBroker http.Handler
	Ready     func(context.Context) error
}

type metricsResponseWriter struct {
	http.ResponseWriter
	status int
}

func (w *metricsResponseWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func NewRouter(dependencies Dependencies) (http.Handler, error) {
	if dependencies.GitBroker == nil || dependencies.Ready == nil {
		return nil, errors.New("HTTP router dependencies are required")
	}
	var requestsTotal atomic.Int64
	var errorsTotal atomic.Int64
	var durationMicrosTotal atomic.Int64

	health := http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		response.Header().Set("Cache-Control", "no-store")
		response.Header().Set("X-Content-Type-Options", "nosniff")
		if request.Method != http.MethodGet && request.Method != http.MethodHead {
			response.Header().Set("Allow", http.MethodGet+", "+http.MethodHead)
			http.Error(response, "method_not_allowed", http.StatusMethodNotAllowed)
			return
		}
		ctx, cancel := context.WithTimeout(request.Context(), 2*time.Second)
		defer cancel()
		if err := dependencies.Ready(ctx); err != nil {
			http.Error(response, "unavailable", http.StatusServiceUnavailable)
			return
		}
		response.WriteHeader(http.StatusNoContent)
	})

	metrics := http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet {
			http.Error(response, "method_not_allowed", http.StatusMethodNotAllowed)
			return
		}
		ctx, cancel := context.WithTimeout(request.Context(), 2*time.Second)
		defer cancel()
		readyVal := 1
		if err := dependencies.Ready(ctx); err != nil {
			readyVal = 0
		}
		response.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		response.Header().Set("Cache-Control", "no-store")
		_, _ = fmt.Fprintf(
			response,
			"# HELP praxis_git_broker_up Whether praxis-git-broker is serving metrics.\n"+
				"# TYPE praxis_git_broker_up gauge\n"+
				"praxis_git_broker_up 1\n"+
				"# HELP praxis_git_broker_ready Whether praxis-git-broker dependencies are ready.\n"+
				"# TYPE praxis_git_broker_ready gauge\n"+
				"praxis_git_broker_ready %d\n"+
				"# HELP praxis_git_broker_requests_total Total Git proxy requests handled.\n"+
				"# TYPE praxis_git_broker_requests_total counter\n"+
				"praxis_git_broker_requests_total %d\n"+
				"# HELP praxis_git_broker_request_errors_total Total Git proxy requests returning 5xx.\n"+
				"# TYPE praxis_git_broker_request_errors_total counter\n"+
				"praxis_git_broker_request_errors_total %d\n"+
				"# HELP praxis_git_broker_request_duration_seconds_sum Total Git proxy request duration in seconds.\n"+
				"# TYPE praxis_git_broker_request_duration_seconds_sum counter\n"+
				"praxis_git_broker_request_duration_seconds_sum %.6f\n",
			readyVal,
			requestsTotal.Load(),
			errorsTotal.Load(),
			float64(durationMicrosTotal.Load())/1e6,
		)
		var otlpBuf bytes.Buffer
		observability.WriteOTLPMetrics(&otlpBuf, "praxis-git-broker")
		_, _ = response.Write(otlpBuf.Bytes())
	})

	observedGitBroker := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		mw := &metricsResponseWriter{ResponseWriter: w, status: http.StatusOK}
		dependencies.GitBroker.ServeHTTP(mw, r)
		requestsTotal.Add(1)
		if mw.status >= 500 {
			errorsTotal.Add(1)
		}
		durationMicrosTotal.Add(time.Since(started).Microseconds())
	})

	router := http.NewServeMux()
	router.Handle("/live", health)
	router.Handle("/ready", health)
	router.Handle("/metrics", metrics)
	router.Handle("/api/git/v1/", observedGitBroker)
	return router, nil
}
