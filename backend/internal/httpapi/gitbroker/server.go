package gitbroker

import (
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	domain "github.com/domainry/praxis-git-broker/internal/domain/gitbroker"
	"github.com/domainry/praxis-identity-sdk/runtimeidentity"
)

const (
	repositoryPrefix       = "/api/git/v1/repositories/"
	maximumRequestBytes    = int64(1 << 30)
	maximumResponseBytes   = int64(8 << 30)
	maximumIdentifierBytes = 128
	maximumRevisionBytes   = 256
)

type ProxyInput struct {
	Repository    domain.RepositoryRequest
	Method        domain.ProtocolMethod
	Service       domain.GitService
	RequestHeader map[string][]string
	ReadBody      func([]byte) (int, error)
}

type ProxyResponse struct {
	StatusCode int
	Header     map[string][]string
	ReadBody   func([]byte) (int, error)
	CloseBody  func() error
}

type ExecuteProxy func(context.Context, ProxyInput) (ProxyResponse, error)

type Dependencies struct {
	Verifier        *runtimeidentity.Verifier
	CanonicalOrigin string
	Execute         ExecuteProxy
}

type server struct {
	execute ExecuteProxy
}

func New(dependencies Dependencies) (http.Handler, error) {
	if dependencies.Verifier == nil || dependencies.Execute == nil {
		return nil, errors.New("Git broker dependencies are required")
	}
	handler := &server{execute: dependencies.Execute}
	return dependencies.Verifier.Require(runtimeidentity.EndpointPolicy{
		Audience: domain.Audience, Capability: domain.ProxyCapability, PublicOrigin: dependencies.CanonicalOrigin,
	}, http.HandlerFunc(handler.serve))
}

func (server *server) serve(response http.ResponseWriter, request *http.Request) {
	setSecurityHeaders(response.Header())
	principal, ok := runtimeidentity.PrincipalFromContext(request.Context())
	grant, granted := principal.Grant(domain.ProxyCapability)
	if !ok || !granted || len(grant.DataScopes) != 1 || grant.DataScopes[0] != "owner" ||
		principal.Assurance != runtimeidentity.RuntimeKeyAssurance {
		writeError(response, http.StatusForbidden, "forbidden")
		return
	}
	repositoryID, method, service, operation, ok := parseGitRequest(request)
	if !ok {
		writeError(response, http.StatusBadRequest, "invalid_request")
		return
	}
	workspaceID, ok := exactSafeHeader(request.Header, "X-Praxis-Workspace-ID", maximumIdentifierBytes)
	if !ok {
		writeError(response, http.StatusBadRequest, "invalid_request")
		return
	}
	bindingRevision, ok := exactSafeHeader(request.Header, "X-Praxis-Repository-Revision", maximumRevisionBytes)
	if !ok {
		writeError(response, http.StatusBadRequest, "invalid_request")
		return
	}
	request.Header.Del("Authorization")
	request.Header.Del("DPoP")
	request.Header.Del("X-Praxis-Workspace-ID")
	request.Header.Del("X-Praxis-Repository-Revision")
	if request.Header.Get("Cookie") != "" || request.Header.Get("Origin") != "" || request.Header.Get("Content-Encoding") != "" ||
		request.Header.Get("Forwarded") != "" || request.Header.Get("X-Forwarded-For") != "" || request.Header.Get("Proxy-Authorization") != "" {
		writeError(response, http.StatusBadRequest, "invalid_request")
		return
	}
	body := http.MaxBytesReader(response, request.Body, maximumRequestBytes)
	if method == domain.ProtocolMethodGet {
		_ = request.Body.Close()
		body = http.MaxBytesReader(response, http.NoBody, 0)
	}
	defer body.Close()
	ctx, cancel := contextWithTimeout(request, 15*time.Minute)
	defer cancel()
	result, err := server.execute(ctx, ProxyInput{
		Repository: domain.RepositoryRequest{
			Principal: domain.RuntimePrincipal{
				TenantID: principal.TenantID, UserID: principal.UserID, RuntimeID: principal.RuntimeID,
				AuthorizationRevision: principal.Authorization.AuthorizationRevision,
			},
			WorkspaceID: workspaceID, RepositoryBindingID: repositoryID, BindingRevision: bindingRevision, Operation: operation,
		},
		Method: method, Service: service, RequestHeader: cloneGitHeaders(request.Header), ReadBody: body.Read,
	})
	if err != nil {
		if errors.Is(err, domain.ErrForbidden) {
			writeError(response, http.StatusForbidden, "forbidden")
			return
		}
		writeError(response, http.StatusBadGateway, "repository_unavailable")
		return
	}
	defer result.CloseBody()
	for name, values := range result.Header {
		for _, value := range values {
			response.Header().Add(name, value)
		}
	}
	response.WriteHeader(result.StatusCode)
	written, copyErr := io.Copy(response, io.LimitReader(bodyReader(result.ReadBody), maximumResponseBytes))
	if copyErr != nil {
		return
	}
	if written == maximumResponseBytes {
		var overflow [1]byte
		if count, _ := result.ReadBody(overflow[:]); count != 0 {
			overflow[0] = 0
			return
		}
	}
}

func parseGitRequest(request *http.Request) (string, domain.ProtocolMethod, domain.GitService, domain.GitOperation, bool) {
	if request == nil || !strings.HasPrefix(request.URL.EscapedPath(), repositoryPrefix) {
		return "", "", "", "", false
	}
	remainder := strings.TrimPrefix(request.URL.EscapedPath(), repositoryPrefix)
	if request.Method == http.MethodGet {
		if !strings.HasSuffix(remainder, "/info/refs") {
			return "", "", "", "", false
		}
		repositoryID := strings.TrimSuffix(remainder, "/info/refs")
		if !safeIdentifier(repositoryID, maximumIdentifierBytes) {
			return "", "", "", "", false
		}
		switch request.URL.RawQuery {
		case "service=git-upload-pack":
			return repositoryID, domain.ProtocolMethodGet, domain.GitServiceUploadPack, domain.OperationFetch, true
		case "service=git-receive-pack":
			return repositoryID, domain.ProtocolMethodGet, domain.GitServiceReceivePack, domain.OperationPush, true
		default:
			return "", "", "", "", false
		}
	}
	parts := strings.Split(remainder, "/")
	if request.Method != http.MethodPost || request.URL.RawQuery != "" || len(parts) != 2 {
		return "", "", "", "", false
	}
	if !safeIdentifier(parts[0], maximumIdentifierBytes) {
		return "", "", "", "", false
	}
	mediaType, parameters, err := mime.ParseMediaType(request.Header.Get("Content-Type"))
	if err != nil || len(parameters) != 0 {
		return "", "", "", "", false
	}
	switch parts[1] {
	case "git-upload-pack":
		return parts[0], domain.ProtocolMethodPost, domain.GitServiceUploadPack, domain.OperationFetch,
			mediaType == "application/x-git-upload-pack-request"
	case "git-receive-pack":
		return parts[0], domain.ProtocolMethodPost, domain.GitServiceReceivePack, domain.OperationPush,
			mediaType == "application/x-git-receive-pack-request"
	default:
		return "", "", "", "", false
	}
}

func exactSafeHeader(header http.Header, name string, maximum int) (string, bool) {
	values := header.Values(name)
	if len(values) != 1 || !safeIdentifier(values[0], maximum) {
		return "", false
	}
	return values[0], true
}

func safeIdentifier(value string, maximum int) bool {
	if value == "" || len(value) > maximum || value != strings.TrimSpace(value) {
		return false
	}
	for _, character := range value {
		if character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' || character >= '0' && character <= '9' ||
			character == '-' || character == '_' || character == '.' || character == ':' {
			continue
		}
		return false
	}
	return true
}

func cloneGitHeaders(header http.Header) map[string][]string {
	result := map[string][]string{}
	for _, name := range []string{"Accept", "Content-Type", "Git-Protocol"} {
		if values := header.Values(name); len(values) > 0 {
			result[name] = append([]string(nil), values...)
		}
	}
	return result
}

func setSecurityHeaders(header http.Header) {
	header.Set("Cache-Control", "no-store")
	header.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("Referrer-Policy", "no-referrer")
}

func writeError(response http.ResponseWriter, status int, code string) {
	setSecurityHeaders(response.Header())
	response.Header().Set("Content-Type", "application/json")
	response.WriteHeader(status)
	_, _ = response.Write([]byte(`{"error":"` + code + `"}`))
}

func contextWithTimeout(request *http.Request, timeout time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(request.Context(), timeout)
}

type bodyReader func([]byte) (int, error)

func (read bodyReader) Read(buffer []byte) (int, error) { return read(buffer) }
