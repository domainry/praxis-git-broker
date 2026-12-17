package gitbroker

import (
	"context"
	"log/slog"
	"time"

	domain "github.com/domainry/praxis-git-broker/internal/domain/gitbroker"
	"github.com/domainry/praxis-git-broker/internal/observability"
)

type ProxyCapabilities interface {
	Resolve(context.Context, domain.RepositoryRequest) (domain.RepositoryTarget, error)
	Use(context.Context, domain.RepositoryRequest, domain.RepositoryTarget) (domain.Credential, error)
	RecordRepositoryAccess(context.Context, domain.RepositoryAccessEvent) error
	RoundTrip(context.Context, domain.RepositoryTarget, domain.Credential, ProxyUpstreamRequest) (ProxyUpstreamResponse, error)
	Now() time.Time
}

type ProxyUpstreamRequest struct {
	Method        domain.ProtocolMethod
	Service       domain.GitService
	RequestHeader map[string][]string
	ReadBody      func([]byte) (int, error)
}

type ProxyUpstreamResponse struct {
	StatusCode int
	Header     map[string][]string
	ReadBody   func([]byte) (int, error)
	CloseBody  func() error
}

type ProxyInput struct {
	Repository domain.RepositoryRequest
	Upstream   ProxyUpstreamRequest
}

func Proxy(
	ctx context.Context,
	capabilities ProxyCapabilities,
	input ProxyInput,
) (ProxyUpstreamResponse, error) {
	if ctx == nil || capabilities == nil || input.Repository.Validate() != nil || input.Upstream.Method.Validate() != nil ||
		input.Upstream.Service.Validate() != nil || input.Upstream.ReadBody == nil {
		return ProxyUpstreamResponse{}, domain.ErrForbidden
	}
	target, err := capabilities.Resolve(ctx, input.Repository)
	if err != nil || !target.Matches(input.Repository) {
		recordRepositoryRejection(ctx, capabilities, input.Repository, domain.RepositoryAccessScopeMismatch)
		return ProxyUpstreamResponse{}, domain.ErrForbidden
	}
	if !input.Upstream.Service.Supports(input.Repository.Operation) {
		recordRepositoryRejection(ctx, capabilities, input.Repository, domain.RepositoryAccessOperationMismatch)
		return ProxyUpstreamResponse{}, domain.ErrForbidden
	}
	credential := domain.Credential{}
	if target.Provider != domain.ProviderPublic {
		credential, err = capabilities.Use(ctx, input.Repository, target)
		if err != nil || credential.Empty() {
			credential.Clear()
			recordRepositoryRejection(ctx, capabilities, input.Repository, domain.RepositoryAccessCredentialRejected)
			return ProxyUpstreamResponse{}, domain.ErrForbidden
		}
		defer credential.Clear()
	}
	event, err := domain.NewRepositoryAccessEvent(
		input.Repository, domain.RepositoryCapabilityUsed, domain.RepositoryAccessAllowed,
		domain.RepositoryAccessAuthorized, capabilities.Now(),
	)
	if err != nil {
		return ProxyUpstreamResponse{}, domain.ErrRepositoryUnavailable
	}
	if err := capabilities.RecordRepositoryAccess(ctx, event); err != nil {
		return ProxyUpstreamResponse{}, domain.ErrRepositoryUnavailable
	}
	started := time.Now()
	response, err := capabilities.RoundTrip(ctx, target, credential, input.Upstream)
	if err != nil || response.StatusCode < 200 || response.StatusCode > 599 || response.ReadBody == nil || response.CloseBody == nil {
		if response.CloseBody != nil {
			_ = response.CloseBody()
		}
		errCode := "invalid_upstream_response"
		if err != nil {
			errCode = err.Error()
		}
		observability.LogBizEvent(ctx, nil, slog.LevelError, "praxis-git-broker", "git.proxy.upstream_failed", map[string]any{
			"tenant_id":             input.Repository.Principal.TenantID,
			"repository_binding_id": input.Repository.RepositoryBindingID,
			"operation":             string(input.Repository.Operation),
			"provider":              string(target.Provider),
			"http_status":           response.StatusCode,
			"stage":                 "upstream_roundtrip",
			"error_code":            errCode,
			"duration_ms":           time.Since(started).Milliseconds(),
			"retryable":             true,
		})
		return ProxyUpstreamResponse{}, domain.ErrRepositoryUnavailable
	}
	return response, nil
}

func recordRepositoryRejection(
	ctx context.Context,
	capabilities ProxyCapabilities,
	request domain.RepositoryRequest,
	reason domain.RepositoryAccessReason,
) {
	observability.LogBizEvent(ctx, nil, slog.LevelWarn, "praxis-git-broker", "git.proxy.rejected", map[string]any{
		"tenant_id":             request.Principal.TenantID,
		"repository_binding_id": request.RepositoryBindingID,
		"operation":             string(request.Operation),
		"reason":                string(reason),
		"stage":                 "authorize",
	})
	event, err := domain.NewRepositoryAccessEvent(
		request, domain.RepositoryAccessRejected, domain.RepositoryAccessDenied, reason, capabilities.Now(),
	)
	if err != nil {
		return
	}
	auditContext, cancel := context.WithTimeout(context.WithoutCancel(ctx), 500*time.Millisecond)
	defer cancel()
	_ = capabilities.RecordRepositoryAccess(auditContext, event)
}
