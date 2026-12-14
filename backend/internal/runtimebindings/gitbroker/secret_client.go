package gitbroker

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"time"

	domain "github.com/domainry/praxis-git-broker/internal/domain/gitbroker"
	"github.com/domainry/praxis-identity-sdk/serviceidentity"
)

const secretUsePath = "/api/secret-service/v1/use"

var secretUseGrant = serviceidentity.Grant{Resource: "secret_value", Action: "use"}

type SecretClientConfig struct {
	Endpoint        string
	Development     bool
	DevelopmentHost string
}

type SecretClient struct {
	http     *serviceHTTPClient
	identity *serviceidentity.Client
}

func NewSecretClient(ctx context.Context, config SecretClientConfig, identity *serviceidentity.Client) (*SecretClient, error) {
	if identity == nil {
		return nil, domain.ErrRepositoryUnavailable
	}
	client, err := newServiceHTTPClient(ctx, serviceHTTPConfig(config))
	if err != nil {
		return nil, domain.ErrRepositoryUnavailable
	}
	return &SecretClient{http: client, identity: identity}, nil
}

func (client *SecretClient) CloseIdleConnections() { client.http.CloseIdleConnections() }

type secretUseRequest struct {
	UserID             string `json:"user_id"`
	RuntimeID          string `json:"runtime_id"`
	WorkspaceID        string `json:"workspace_id"`
	GrantID            string `json:"grant_id"`
	SecretID           string `json:"secret_id"`
	RouteKey           string `json:"route_key"`
	RouteRevision      string `json:"route_revision"`
	ConnectionKey      string `json:"connection_key"`
	ConnectionRevision string `json:"connection_revision"`
	Purpose            string `json:"purpose"`
}

func (client *SecretClient) Use(ctx context.Context, input domain.RepositoryRequest, target domain.RepositoryTarget) (domain.Credential, error) {
	if client == nil || client.http == nil || client.identity == nil || !target.Matches(input) || target.Provider == domain.ProviderPublic {
		return domain.Credential{}, domain.ErrForbidden
	}
	token, err := client.identity.Token(ctx, input.Principal.TenantID, "praxis-secret", []serviceidentity.Grant{secretUseGrant})
	if err != nil || !token.ExpiresAt().After(time.Now().UTC()) || token.ExpiresAt().After(time.Now().UTC().Add(5*time.Minute)) {
		return domain.Credential{}, domain.ErrForbidden
	}
	payload, err := json.Marshal(secretUseRequest{
		UserID: input.Principal.UserID, RuntimeID: input.Principal.RuntimeID, WorkspaceID: input.WorkspaceID,
		GrantID: target.CredentialGrantID, SecretID: target.CredentialSecretID,
		RouteKey: target.RepositoryBindingID, RouteRevision: target.BindingRevision,
		ConnectionKey: target.ConnectionID, ConnectionRevision: target.ConnectionRevision, Purpose: "git_repository",
	})
	if err != nil {
		return domain.Credential{}, domain.ErrForbidden
	}
	defer clear(payload)
	request, err := client.http.request(ctx, http.MethodPost, secretUsePath, bytes.NewReader(payload))
	if err != nil {
		return domain.Credential{}, domain.ErrForbidden
	}
	request.Header.Set("Authorization", "Bearer "+token.Bearer())
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/octet-stream")
	response, err := client.http.client.Do(request)
	if err != nil {
		return domain.Credential{}, domain.ErrForbidden
	}
	defer response.Body.Close()
	mediaType, parameters, mediaErr := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if response.StatusCode != http.StatusOK || response.Header.Get("Content-Encoding") != "" || mediaErr != nil ||
		mediaType != "application/octet-stream" || len(parameters) != 0 {
		return domain.Credential{}, domain.ErrForbidden
	}
	value, err := io.ReadAll(io.LimitReader(response.Body, 16<<10+1))
	if err != nil || len(value) > 16<<10 {
		clear(value)
		return domain.Credential{}, domain.ErrForbidden
	}
	credential, err := domain.NewCredential(value)
	clear(value)
	if err != nil {
		return domain.Credential{}, domain.ErrForbidden
	}
	return credential, nil
}
