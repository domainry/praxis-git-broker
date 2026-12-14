package gitbroker

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"
)

type RepositoryAccessEventType string

const (
	RepositoryCapabilityUsed RepositoryAccessEventType = "git.repository_capability_used"
	RepositoryAccessRejected RepositoryAccessEventType = "git.repository_access_rejected"
)

type RepositoryAccessOutcome string

const (
	RepositoryAccessAllowed RepositoryAccessOutcome = "allowed"
	RepositoryAccessDenied  RepositoryAccessOutcome = "denied"
)

type RepositoryAccessReason string

const (
	RepositoryAccessAuthorized         RepositoryAccessReason = "authorized"
	RepositoryAccessScopeMismatch      RepositoryAccessReason = "repository_scope_mismatch"
	RepositoryAccessOperationMismatch  RepositoryAccessReason = "operation_mismatch"
	RepositoryAccessCredentialRejected RepositoryAccessReason = "credential_rejected"
)

type RepositoryAccessEvent struct {
	Event                       RepositoryAccessEventType
	Outcome                     RepositoryAccessOutcome
	Reason                      RepositoryAccessReason
	TenantID                    string
	UserID                      string
	RuntimeID                   string
	AuthorizationRevisionDigest string
	WorkspaceDigest             string
	RepositoryBindingDigest     string
	Operation                   GitOperation
	OccurredAt                  time.Time
}

func NewRepositoryAccessEvent(
	request RepositoryRequest,
	event RepositoryAccessEventType,
	outcome RepositoryAccessOutcome,
	reason RepositoryAccessReason,
	occurredAt time.Time,
) (RepositoryAccessEvent, error) {
	if request.Validate() != nil {
		return RepositoryAccessEvent{}, ErrForbidden
	}
	value := RepositoryAccessEvent{
		Event: event, Outcome: outcome, Reason: reason,
		TenantID: request.Principal.TenantID, UserID: request.Principal.UserID, RuntimeID: request.Principal.RuntimeID,
		AuthorizationRevisionDigest: accessResourceDigest("authorization_revision", request.Principal.AuthorizationRevision),
		WorkspaceDigest:             accessResourceDigest("workspace", request.WorkspaceID),
		RepositoryBindingDigest:     accessResourceDigest("repository_binding", request.RepositoryBindingID+"\x00"+request.BindingRevision),
		Operation:                   request.Operation, OccurredAt: occurredAt.UTC(),
	}
	if value.Validate() != nil {
		return RepositoryAccessEvent{}, ErrInvalid
	}
	return value, nil
}

func (value RepositoryAccessEvent) Validate() error {
	if !identifierPattern.MatchString(value.TenantID) || !identifierPattern.MatchString(value.UserID) ||
		!identifierPattern.MatchString(value.RuntimeID) || !validSHA256Digest(value.AuthorizationRevisionDigest) ||
		!validSHA256Digest(value.WorkspaceDigest) || !validSHA256Digest(value.RepositoryBindingDigest) ||
		value.Operation.Validate() != nil || value.OccurredAt.IsZero() {
		return ErrInvalid
	}
	switch value.Event {
	case RepositoryCapabilityUsed:
		if value.Outcome != RepositoryAccessAllowed || value.Reason != RepositoryAccessAuthorized {
			return ErrInvalid
		}
	case RepositoryAccessRejected:
		if value.Outcome != RepositoryAccessDenied {
			return ErrInvalid
		}
		switch value.Reason {
		case RepositoryAccessScopeMismatch, RepositoryAccessOperationMismatch, RepositoryAccessCredentialRejected:
		default:
			return ErrInvalid
		}
	default:
		return ErrInvalid
	}
	return nil
}

func (RepositoryAccessEvent) String() string   { return "[redacted Git repository access event]" }
func (RepositoryAccessEvent) GoString() string { return "[redacted Git repository access event]" }

func accessResourceDigest(kind, identifier string) string {
	digest := sha256.Sum256([]byte("praxis-git-broker-access-v1\x00" + kind + "\x00" + strings.TrimSpace(identifier)))
	return hex.EncodeToString(digest[:])
}

func validSHA256Digest(value string) bool {
	if len(value) != sha256.Size*2 || value != strings.ToLower(strings.TrimSpace(value)) {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == sha256.Size
}
