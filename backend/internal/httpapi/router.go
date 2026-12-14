package httpapi

import (
	"context"
	"errors"
	"net/http"
	"time"
)

type Dependencies struct {
	GitBroker http.Handler
	Ready     func(context.Context) error
}

func NewRouter(dependencies Dependencies) (http.Handler, error) {
	if dependencies.GitBroker == nil || dependencies.Ready == nil {
		return nil, errors.New("HTTP router dependencies are required")
	}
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
	router := http.NewServeMux()
	router.Handle("/live", health)
	router.Handle("/ready", health)
	router.Handle("/api/git/v1/", dependencies.GitBroker)
	return router, nil
}
