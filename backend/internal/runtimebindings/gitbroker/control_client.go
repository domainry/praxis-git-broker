package gitbroker

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	domain "github.com/domainry/praxis-git-broker/internal/domain/gitbroker"
	"github.com/domainry/praxis-identity-sdk/serviceidentity"
)

const controlRepositoryPath = "/api/control-service/v1/repositories/resolve"

var controlRepositoryGrant = serviceidentity.Grant{Resource: "repository", Action: "resolve"}

type ControlClientConfig struct {
	Endpoint        string
	Development     bool
	DevelopmentHost string
}

type ControlClient struct {
	http     *serviceHTTPClient
	identity *serviceidentity.Client
}

func NewControlClient(ctx context.Context, config ControlClientConfig, identity *serviceidentity.Client) (*ControlClient, error) {
	if identity == nil {
		return nil, domain.ErrRepositoryUnavailable
	}
	client, err := newServiceHTTPClient(ctx, serviceHTTPConfig(config))
	if err != nil {
		return nil, domain.ErrRepositoryUnavailable
	}
	return &ControlClient{http: client, identity: identity}, nil
}

func (client *ControlClient) CloseIdleConnections() { client.http.CloseIdleConnections() }

type controlRepositoryRequest struct {
	UserID              string `json:"user_id"`
	RuntimeID           string `json:"runtime_id"`
	WorkspaceID         string `json:"workspace_id"`
	RepositoryBindingID string `json:"repository_binding_id"`
	BindingRevision     string `json:"binding_revision"`
	Operation           string `json:"operation"`
}

type controlRepositoryResponse struct {
	TenantID            string `json:"tenant_id"`
	UserID              string `json:"user_id"`
	RuntimeID           string `json:"runtime_id"`
	WorkspaceID         string `json:"workspace_id"`
	RepositoryBindingID string `json:"repository_binding_id"`
	BindingRevision     string `json:"binding_revision"`
	Access              string `json:"access"`
	Provider            string `json:"provider"`
	UpstreamOrigin      string `json:"upstream_origin"`
	RepositoryPath      string `json:"repository_path"`
	ConnectionID        string `json:"connection_id"`
	ConnectionRevision  string `json:"connection_revision"`
	CredentialSecretID  string `json:"credential_secret_id"`
	CredentialGrantID   string `json:"credential_grant_id"`
}

func (client *ControlClient) Resolve(ctx context.Context, input domain.RepositoryRequest) (domain.RepositoryTarget, error) {
	if client == nil || client.http == nil || client.identity == nil || input.Validate() != nil {
		return domain.RepositoryTarget{}, domain.ErrForbidden
	}
	token, err := client.identity.Token(ctx, input.Principal.TenantID, "praxis-control", []serviceidentity.Grant{controlRepositoryGrant})
	if err != nil || !token.ExpiresAt().After(time.Now().UTC()) || token.ExpiresAt().After(time.Now().UTC().Add(5*time.Minute)) {
		return domain.RepositoryTarget{}, domain.ErrForbidden
	}
	payload, err := json.Marshal(controlRepositoryRequest{
		UserID: input.Principal.UserID, RuntimeID: input.Principal.RuntimeID, WorkspaceID: input.WorkspaceID,
		RepositoryBindingID: input.RepositoryBindingID, BindingRevision: input.BindingRevision, Operation: string(input.Operation),
	})
	if err != nil {
		return domain.RepositoryTarget{}, domain.ErrForbidden
	}
	defer clear(payload)
	request, err := client.http.request(ctx, http.MethodPost, controlRepositoryPath, bytes.NewReader(payload))
	if err != nil {
		return domain.RepositoryTarget{}, domain.ErrForbidden
	}
	request.Header.Set("Authorization", "Bearer "+token.Bearer())
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response, err := client.http.client.Do(request)
	if err != nil {
		return domain.RepositoryTarget{}, domain.ErrForbidden
	}
	defer response.Body.Close()
	content, err := io.ReadAll(io.LimitReader(response.Body, 16<<10+1))
	if err != nil || len(content) == 0 || len(content) > 16<<10 || response.StatusCode != http.StatusOK || response.Header.Get("Content-Encoding") != "" {
		clear(content)
		return domain.RepositoryTarget{}, domain.ErrForbidden
	}
	defer clear(content)
	if !validControlJSON(response.Header) || duplicateJSONNames(content) != nil {
		return domain.RepositoryTarget{}, domain.ErrForbidden
	}
	var result controlRepositoryResponse
	decoder := json.NewDecoder(bytes.NewReader(content))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&result) != nil || decoder.Decode(&struct{}{}) != io.EOF {
		return domain.RepositoryTarget{}, domain.ErrForbidden
	}
	target := domain.RepositoryTarget{
		TenantID: result.TenantID, UserID: result.UserID, RuntimeID: result.RuntimeID, WorkspaceID: result.WorkspaceID,
		RepositoryBindingID: result.RepositoryBindingID, BindingRevision: result.BindingRevision,
		Access: domain.RepositoryAccess(result.Access), Provider: domain.ProviderKind(result.Provider), UpstreamOrigin: result.UpstreamOrigin,
		RepositoryPath: result.RepositoryPath, ConnectionID: result.ConnectionID, ConnectionRevision: result.ConnectionRevision,
		CredentialSecretID: result.CredentialSecretID, CredentialGrantID: result.CredentialGrantID,
	}
	if !target.Matches(input) {
		return domain.RepositoryTarget{}, domain.ErrForbidden
	}
	return target, nil
}

func validControlJSON(header http.Header) bool {
	values := header.Values("Content-Type")
	if len(values) != 1 {
		return false
	}
	mediaType, parameters, err := mime.ParseMediaType(values[0])
	return err == nil && mediaType == "application/json" &&
		(len(parameters) == 0 || len(parameters) == 1 && strings.EqualFold(parameters["charset"], "utf-8"))
}
