package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/domainry/praxis-git-broker/internal/composition/databasehost"
	gitbrokerhttp "github.com/domainry/praxis-git-broker/internal/httpapi"
	bindings "github.com/domainry/praxis-git-broker/internal/runtimebindings/gitbroker"
	"github.com/domainry/praxis-identity/runtimeidentity"
	"github.com/domainry/praxis-identity/serviceidentity"
)

const servicePort = "31950"

func main() {
	if err := run(); err != nil {
		slog.Error("praxis-git-broker stopped", "error", err)
		os.Exit(1)
	}
}

func run() error {
	startupContext, cancelStartup := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancelStartup()
	databaseConfig, err := databasehost.ConfigFromEnvironment()
	if err != nil {
		return err
	}
	host, err := databasehost.Open(startupContext, databaseConfig)
	if err != nil {
		return err
	}
	defer host.Close()
	replay, err := bindings.NewReplayStore(startupContext, host.Database(), host.Profile(), host.Renderer())
	if err != nil {
		return err
	}
	development, err := parseBoolean("PRAXIS_GIT_BROKER_DEVELOPMENT")
	if err != nil {
		return err
	}
	developmentPublicHost := strings.TrimSpace(os.Getenv("PRAXIS_GIT_BROKER_DEVELOPMENT_PUBLIC_HOST"))
	developmentIdentityHost := strings.TrimSpace(os.Getenv("PRAXIS_GIT_BROKER_DEVELOPMENT_IDENTITY_HOST"))
	verifier, err := runtimeidentity.LoadVerifierWithOptions(
		strings.TrimSpace(os.Getenv("PRAXIS_IDENTITY_RUNTIME_ISSUER")),
		strings.TrimSpace(os.Getenv("PRAXIS_IDENTITY_TRUST_BUNDLE_FILE")), replay,
		runtimeidentity.VerifierOptions{Development: development, DevelopmentHTTPHosts: nonEmpty(developmentPublicHost)},
	)
	if err != nil {
		return err
	}
	identity, err := serviceidentity.NewClient(serviceidentity.ClientConfig{
		Endpoint: strings.TrimSpace(os.Getenv("IDENTITY_ENDPOINT")), ApplicationKey: "praxis-git-broker",
		KeyID:          strings.TrimSpace(os.Getenv("PRAXIS_GIT_BROKER_WORKLOAD_KEY_ID")),
		PrivateKeyFile: strings.TrimSpace(os.Getenv("PRAXIS_GIT_BROKER_WORKLOAD_PRIVATE_KEY_FILE")),
		Development:    development, DevelopmentHost: developmentIdentityHost,
	})
	if err != nil {
		return err
	}
	control, err := bindings.NewControlClient(startupContext, bindings.ControlClientConfig{
		Endpoint: strings.TrimSpace(os.Getenv("PRAXIS_CONTROL_SERVICE_ENDPOINT")), Development: development,
		DevelopmentHost: strings.TrimSpace(os.Getenv("PRAXIS_GIT_BROKER_DEVELOPMENT_CONTROL_HOST")),
	}, identity)
	if err != nil {
		return err
	}
	defer control.CloseIdleConnections()
	secret, err := bindings.NewSecretClient(startupContext, bindings.SecretClientConfig{
		Endpoint: strings.TrimSpace(os.Getenv("PRAXIS_SECRET_ENDPOINT")), Development: development,
		DevelopmentHost: strings.TrimSpace(os.Getenv("PRAXIS_GIT_BROKER_DEVELOPMENT_SECRET_HOST")),
	}, identity)
	if err != nil {
		return err
	}
	defer secret.CloseIdleConnections()
	upstream, err := bindings.NewUpstream(bindings.UpstreamConfig{
		AllowedPrivateHosts: splitList(os.Getenv("PRAXIS_GIT_BROKER_ALLOWED_PRIVATE_HOSTS")), MaximumResponseBytes: 8 << 30,
	})
	if err != nil {
		return err
	}
	broker, err := gitbrokerhttp.New(gitbrokerhttp.Dependencies{
		Verifier: verifier, CanonicalOrigin: strings.TrimSpace(os.Getenv("PRAXIS_GIT_BROKER_PUBLIC_ORIGIN")),
		Authorizer: control, Credentials: secret, Upstream: upstream,
	})
	if err != nil {
		return err
	}
	health := http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		ctx, cancel := context.WithTimeout(request.Context(), 2*time.Second)
		defer cancel()
		if err := host.Ping(ctx); err != nil {
			http.Error(response, "unavailable", http.StatusServiceUnavailable)
			return
		}
		response.Header().Set("Cache-Control", "no-store")
		response.WriteHeader(http.StatusNoContent)
	})
	router := http.NewServeMux()
	router.Handle("/live", health)
	router.Handle("/ready", health)
	router.Handle("/api/git/v1/", broker)
	server := &http.Server{
		Addr: net.JoinHostPort(environment("PRAXIS_GIT_BROKER_BIND_HOST", "0.0.0.0"), servicePort), Handler: router,
		ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 << 10,
	}
	shutdownContext, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		<-shutdownContext.Done()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = server.Shutdown(ctx)
	}()
	slog.Info("praxis-git-broker listening", "address", server.Addr)
	err = server.ListenAndServe()
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func parseBoolean(name string) (bool, error) {
	value := strings.TrimSpace(os.Getenv(name))
	if value == "" {
		return false, nil
	}
	parsed, err := strconv.ParseBool(value)
	if err != nil {
		return false, errors.New(name + " must be a boolean")
	}
	return parsed, nil
}

func environment(name, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(name)); value != "" {
		return value
	}
	return fallback
}

func splitList(raw string) []string {
	var values []string
	for _, value := range strings.Split(raw, ",") {
		if value = strings.TrimSpace(value); value != "" {
			values = append(values, value)
		}
	}
	return values
}

func nonEmpty(value string) []string {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	return []string{strings.TrimSpace(value)}
}
