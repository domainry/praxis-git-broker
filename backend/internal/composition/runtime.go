package composition

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os/signal"
	"syscall"
	"time"

	"github.com/domainry/praxis-git-broker/internal/composition/databasehost"
	domain "github.com/domainry/praxis-git-broker/internal/domain/gitbroker"
	handlers "github.com/domainry/praxis-git-broker/internal/handlers/gitbroker"
	"github.com/domainry/praxis-git-broker/internal/httpapi"
	"github.com/domainry/praxis-git-broker/internal/observability"
	gitbrokerhttp "github.com/domainry/praxis-git-broker/internal/httpapi/gitbroker"
	bindings "github.com/domainry/praxis-git-broker/internal/runtimebindings/gitbroker"
	"github.com/domainry/praxis-identity-sdk/runtimeidentity"
	"github.com/domainry/praxis-identity-sdk/serviceidentity"
)

func Run(options Options) error {
	if err := options.Validate(); err != nil {
		return err
	}
	startupContext, cancelStartup := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancelStartup()
	host, err := databasehost.Open(startupContext, options.Database)
	if err != nil {
		return err
	}
	defer host.Close()
	replay, err := bindings.NewReplayStore(startupContext, host.Database(), host.Profile(), host.Renderer())
	if err != nil {
		return err
	}
	auditor, err := bindings.NewAccessAuditStore(startupContext, host.Database(), host.Profile(), host.Renderer())
	if err != nil {
		return err
	}
	verifier, err := runtimeidentity.LoadVerifierWithOptions(
		options.RuntimeIssuer, options.RuntimeTrustBundleFile, replay,
		runtimeidentity.VerifierOptions{Development: options.Development, DevelopmentHTTPHosts: nonEmpty(options.DevelopmentPublicHost)},
	)
	if err != nil {
		return err
	}
	identity, err := serviceidentity.NewClient(serviceidentity.ClientConfig{
		Endpoint: options.IdentityEndpoint, ApplicationKey: "praxis-git-broker",
		KeyID: options.WorkloadKeyID, PrivateKeyFile: options.WorkloadPrivateKeyFile,
		Development: options.Development, DevelopmentHost: options.DevelopmentIdentityHost,
	})
	if err != nil {
		return err
	}
	control, err := bindings.NewControlClient(startupContext, bindings.ControlClientConfig{
		Endpoint: options.ControlEndpoint, Development: options.Development, DevelopmentHost: options.DevelopmentControlHost,
	}, identity)
	if err != nil {
		return err
	}
	defer control.CloseIdleConnections()
	secret, err := bindings.NewSecretClient(startupContext, bindings.SecretClientConfig{
		Endpoint: options.SecretEndpoint, Development: options.Development, DevelopmentHost: options.DevelopmentSecretHost,
	}, identity)
	if err != nil {
		return err
	}
	defer secret.CloseIdleConnections()
	upstream, err := bindings.NewUpstream(bindings.UpstreamConfig{
		AllowedPrivateHosts: options.AllowedPrivateHosts, MaximumResponseBytes: 8 << 30,
	})
	if err != nil {
		return err
	}
	capabilities := &proxyCapabilities{
		control: control, secret: secret, auditor: auditor, upstream: upstream, clock: bindings.SystemClock{},
	}
	broker, err := gitbrokerhttp.New(gitbrokerhttp.Dependencies{
		Verifier: verifier, CanonicalOrigin: options.PublicOrigin, Execute: proxyEndpoint(capabilities),
	})
	if err != nil {
		return err
	}
	router, err := httpapi.NewRouter(httpapi.Dependencies{GitBroker: broker, Ready: host.Ping})
	if err != nil {
		return err
	}
	server := &http.Server{
		Addr: net.JoinHostPort(options.BindHost, servicePort), Handler: observability.WrapHTTP("praxis-git-broker", router),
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

type proxyCapabilities struct {
	control  *bindings.ControlClient
	secret   *bindings.SecretClient
	auditor  *bindings.AccessAuditStore
	upstream *bindings.Upstream
	clock    bindings.SystemClock
}

func (capabilities *proxyCapabilities) Resolve(
	ctx context.Context,
	request domain.RepositoryRequest,
) (domain.RepositoryTarget, error) {
	return capabilities.control.Resolve(ctx, request)
}

func (capabilities *proxyCapabilities) Use(
	ctx context.Context,
	request domain.RepositoryRequest,
	target domain.RepositoryTarget,
) (domain.Credential, error) {
	return capabilities.secret.Use(ctx, request, target)
}

func (capabilities *proxyCapabilities) RecordRepositoryAccess(
	ctx context.Context,
	event domain.RepositoryAccessEvent,
) error {
	return capabilities.auditor.RecordRepositoryAccess(ctx, event)
}

func (capabilities *proxyCapabilities) RoundTrip(
	ctx context.Context,
	target domain.RepositoryTarget,
	credential domain.Credential,
	request handlers.ProxyUpstreamRequest,
) (handlers.ProxyUpstreamResponse, error) {
	return capabilities.upstream.RoundTrip(ctx, target, credential, request)
}

func (capabilities *proxyCapabilities) Now() time.Time { return capabilities.clock.Now() }

func proxyEndpoint(capabilities handlers.ProxyCapabilities) gitbrokerhttp.ExecuteProxy {
	return func(ctx context.Context, input gitbrokerhttp.ProxyInput) (gitbrokerhttp.ProxyResponse, error) {
		result, err := handlers.Proxy(ctx, capabilities, handlers.ProxyInput{
			Repository: input.Repository,
			Upstream: handlers.ProxyUpstreamRequest{
				Method: input.Method, Service: input.Service, RequestHeader: input.RequestHeader, ReadBody: input.ReadBody,
			},
		})
		if err != nil {
			return gitbrokerhttp.ProxyResponse{}, err
		}
		return gitbrokerhttp.ProxyResponse{
			StatusCode: result.StatusCode, Header: result.Header, ReadBody: result.ReadBody, CloseBody: result.CloseBody,
		}, nil
	}
}
