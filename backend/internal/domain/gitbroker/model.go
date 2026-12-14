package gitbroker

import (
	"bytes"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

var (
	ErrInvalid               = errors.New("invalid Git broker request")
	ErrForbidden             = errors.New("Git broker request forbidden")
	ErrRepositoryUnavailable = errors.New("Git repository unavailable")
	identifierPattern        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	revisionPattern          = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$`)
	repositoryPathPattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,511}$`)
)

const (
	Audience        = "praxis-git-broker"
	ProxyCapability = "git_repository.proxy"
)

type RuntimePrincipal struct {
	TenantID              string
	UserID                string
	RuntimeID             string
	AuthorizationRevision string
}

func (value RuntimePrincipal) Validate() error {
	if !identifierPattern.MatchString(value.TenantID) || !identifierPattern.MatchString(value.UserID) ||
		!identifierPattern.MatchString(value.RuntimeID) || !revisionPattern.MatchString(value.AuthorizationRevision) {
		return ErrForbidden
	}
	return nil
}

func (value RuntimePrincipal) String() string {
	return fmt.Sprintf("RuntimePrincipal{tenant:%q,user:%q,runtime:%q}", value.TenantID, value.UserID, value.RuntimeID)
}

type RepositoryAccess string

const (
	RepositoryReadOnly  RepositoryAccess = "read_only"
	RepositoryReadWrite RepositoryAccess = "read_write"
)

func (value RepositoryAccess) Validate() error {
	if value != RepositoryReadOnly && value != RepositoryReadWrite {
		return ErrInvalid
	}
	return nil
}

type GitOperation string

const (
	OperationFetch GitOperation = "fetch"
	OperationPush  GitOperation = "push"
)

func (value GitOperation) Validate() error {
	if value != OperationFetch && value != OperationPush {
		return ErrInvalid
	}
	return nil
}

type ProtocolMethod string

const (
	ProtocolMethodGet  ProtocolMethod = "GET"
	ProtocolMethodPost ProtocolMethod = "POST"
)

func (value ProtocolMethod) Validate() error {
	if value != ProtocolMethodGet && value != ProtocolMethodPost {
		return ErrInvalid
	}
	return nil
}

type GitService string

const (
	GitServiceUploadPack  GitService = "git-upload-pack"
	GitServiceReceivePack GitService = "git-receive-pack"
)

func (value GitService) Validate() error {
	if value != GitServiceUploadPack && value != GitServiceReceivePack {
		return ErrInvalid
	}
	return nil
}

func (value GitService) Supports(operation GitOperation) bool {
	return value.Validate() == nil && operation.Validate() == nil &&
		(operation == OperationFetch && value == GitServiceUploadPack || operation == OperationPush && value == GitServiceReceivePack)
}

type RepositoryRequest struct {
	Principal           RuntimePrincipal
	WorkspaceID         string
	RepositoryBindingID string
	BindingRevision     string
	Operation           GitOperation
}

func (value RepositoryRequest) Validate() error {
	if value.Principal.Validate() != nil || !identifierPattern.MatchString(value.WorkspaceID) ||
		!identifierPattern.MatchString(value.RepositoryBindingID) || !revisionPattern.MatchString(value.BindingRevision) ||
		value.Operation.Validate() != nil {
		return ErrForbidden
	}
	return nil
}

type ProviderKind string

const (
	ProviderGitHub ProviderKind = "github"
	ProviderGitLab ProviderKind = "gitlab"
	ProviderGitea  ProviderKind = "gitea"
	ProviderPublic ProviderKind = "public"
)

func (value ProviderKind) Validate() error {
	switch value {
	case ProviderGitHub, ProviderGitLab, ProviderGitea, ProviderPublic:
		return nil
	default:
		return ErrInvalid
	}
}

type RepositoryTarget struct {
	TenantID            string
	UserID              string
	RuntimeID           string
	WorkspaceID         string
	RepositoryBindingID string
	BindingRevision     string
	Access              RepositoryAccess
	Provider            ProviderKind
	UpstreamOrigin      string
	RepositoryPath      string
	ConnectionID        string
	ConnectionRevision  string
	CredentialSecretID  string
	CredentialGrantID   string
}

func (value RepositoryTarget) Validate() error {
	principal := RuntimePrincipal{
		TenantID: value.TenantID, UserID: value.UserID, RuntimeID: value.RuntimeID,
		AuthorizationRevision: "validation",
	}
	if principal.Validate() != nil || !identifierPattern.MatchString(value.WorkspaceID) ||
		!identifierPattern.MatchString(value.RepositoryBindingID) || !revisionPattern.MatchString(value.BindingRevision) ||
		value.Access.Validate() != nil || value.Provider.Validate() != nil || !validUpstreamOrigin(value.UpstreamOrigin) ||
		!validRepositoryPath(value.RepositoryPath) {
		return ErrRepositoryUnavailable
	}
	credentialFields := []string{value.ConnectionID, value.ConnectionRevision, value.CredentialSecretID, value.CredentialGrantID}
	if value.Provider == ProviderPublic {
		for _, field := range credentialFields {
			if field != "" {
				return ErrRepositoryUnavailable
			}
		}
		return nil
	}
	for index, field := range credentialFields {
		if index == 1 {
			if !revisionPattern.MatchString(field) {
				return ErrRepositoryUnavailable
			}
			continue
		}
		if !identifierPattern.MatchString(field) {
			return ErrRepositoryUnavailable
		}
	}
	return nil
}

func (value RepositoryTarget) Matches(request RepositoryRequest) bool {
	return value.Validate() == nil && request.Validate() == nil &&
		value.TenantID == request.Principal.TenantID && value.UserID == request.Principal.UserID &&
		value.RuntimeID == request.Principal.RuntimeID && value.WorkspaceID == request.WorkspaceID &&
		value.RepositoryBindingID == request.RepositoryBindingID && value.BindingRevision == request.BindingRevision &&
		(request.Operation != OperationPush || value.Access == RepositoryReadWrite)
}

func validUpstreamOrigin(raw string) bool {
	parsed, err := url.Parse(raw)
	return err == nil && raw == strings.TrimSpace(raw) && parsed.Scheme == "https" && parsed.Host != "" &&
		parsed.User == nil && parsed.Path == "" && parsed.RawPath == "" && parsed.RawQuery == "" &&
		!parsed.ForceQuery && parsed.Fragment == ""
}

func validRepositoryPath(value string) bool {
	return repositoryPathPattern.MatchString(value) && value == strings.Trim(value, "/") &&
		!strings.Contains(value, "//") && !strings.Contains(value, "/../") &&
		!strings.HasPrefix(value, "../") && !strings.HasSuffix(value, "/..")
}

type Credential struct {
	value []byte
}

func NewCredential(value []byte) (Credential, error) {
	if len(value) < 8 || len(value) > 16<<10 || !bytes.Equal(bytes.TrimSpace(value), value) || bytes.IndexAny(value, "\x00\r\n") >= 0 {
		return Credential{}, ErrRepositoryUnavailable
	}
	return Credential{value: append([]byte(nil), value...)}, nil
}

func (value Credential) Bytes() []byte { return append([]byte(nil), value.value...) }

func (value Credential) Empty() bool { return len(value.value) == 0 }

func (value *Credential) Clear() {
	if value == nil {
		return
	}
	for index := range value.value {
		value.value[index] = 0
	}
	value.value = nil
}

func (Credential) String() string   { return "[git-credential]" }
func (Credential) GoString() string { return "[git-credential]" }
