package gitbroker

import (
	"context"
	"errors"
	"io"

	domain "github.com/domainry/praxis-git-broker/internal/domain/gitbroker"
)

type RepositoryAuthorizer interface {
	Resolve(context.Context, domain.RepositoryRequest) (domain.RepositoryTarget, error)
}

type CredentialSource interface {
	Use(context.Context, domain.RepositoryRequest, domain.RepositoryTarget) (domain.Credential, error)
}

type UpstreamRequest struct {
	Method        string
	Service       string
	RequestHeader map[string][]string
	Body          io.Reader
}

type UpstreamResponse struct {
	StatusCode int
	Header     map[string][]string
	Body       io.ReadCloser
}

type UpstreamPort interface {
	RoundTrip(context.Context, domain.RepositoryTarget, domain.Credential, UpstreamRequest) (UpstreamResponse, error)
}

type ProxyInput struct {
	Repository domain.RepositoryRequest
	Upstream   UpstreamRequest
}

func Proxy(
	ctx context.Context,
	authorizer RepositoryAuthorizer,
	credentials CredentialSource,
	upstream UpstreamPort,
	input ProxyInput,
) (UpstreamResponse, error) {
	if ctx == nil || authorizer == nil || credentials == nil || upstream == nil || input.Repository.Validate() != nil ||
		(input.Upstream.Method != "GET" && input.Upstream.Method != "POST") ||
		(input.Upstream.Service != "git-upload-pack" && input.Upstream.Service != "git-receive-pack") || input.Upstream.Body == nil {
		return UpstreamResponse{}, domain.ErrForbidden
	}
	target, err := authorizer.Resolve(ctx, input.Repository)
	if err != nil || !target.Matches(input.Repository) {
		return UpstreamResponse{}, domain.ErrForbidden
	}
	if input.Repository.Operation == domain.OperationPush && input.Upstream.Service != "git-receive-pack" ||
		input.Repository.Operation == domain.OperationFetch && input.Upstream.Service != "git-upload-pack" {
		return UpstreamResponse{}, domain.ErrForbidden
	}
	credential := domain.Credential{}
	if target.Provider != domain.ProviderPublic {
		credential, err = credentials.Use(ctx, input.Repository, target)
		if err != nil || credential.Empty() {
			credential.Clear()
			return UpstreamResponse{}, domain.ErrForbidden
		}
		defer credential.Clear()
	}
	response, err := upstream.RoundTrip(ctx, target, credential, input.Upstream)
	if err != nil || response.StatusCode < 200 || response.StatusCode > 599 || response.Body == nil {
		if response.Body != nil {
			_ = response.Body.Close()
		}
		return UpstreamResponse{}, domain.ErrRepositoryUnavailable
	}
	return response, nil
}

func IsForbidden(err error) bool { return errors.Is(err, domain.ErrForbidden) }
