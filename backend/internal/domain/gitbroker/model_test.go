package gitbroker

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestRepositoryTargetRequiresExactRuntimeWorkspaceAndBinding(t *testing.T) {
	request := RepositoryRequest{
		Principal:   RuntimePrincipal{TenantID: "tenant-a", UserID: "user-a", RuntimeID: "runtime-a", AuthorizationRevision: "revision-a"},
		WorkspaceID: "workspace-a", RepositoryBindingID: "repository-a", BindingRevision: "binding-a", Operation: OperationFetch,
	}
	target := RepositoryTarget{
		TenantID: "tenant-a", UserID: "user-a", RuntimeID: "runtime-a", WorkspaceID: "workspace-a",
		RepositoryBindingID: "repository-a", BindingRevision: "binding-a", Access: RepositoryReadOnly,
		Provider: ProviderGitHub, UpstreamOrigin: "https://github.com", RepositoryPath: "owner/repository.git",
		ConnectionID: "connection-a", ConnectionRevision: "connection-a-v1", CredentialSecretID: "secret-a", CredentialGrantID: "grant-a",
	}
	if !target.Matches(request) {
		t.Fatal("expected exact target to match")
	}
	mutations := map[string]func(*RepositoryRequest){
		"tenant":    func(value *RepositoryRequest) { value.Principal.TenantID = "tenant-b" },
		"user":      func(value *RepositoryRequest) { value.Principal.UserID = "user-b" },
		"runtime":   func(value *RepositoryRequest) { value.Principal.RuntimeID = "runtime-b" },
		"workspace": func(value *RepositoryRequest) { value.WorkspaceID = "workspace-b" },
		"binding":   func(value *RepositoryRequest) { value.RepositoryBindingID = "repository-b" },
		"revision":  func(value *RepositoryRequest) { value.BindingRevision = "binding-b" },
		"push":      func(value *RepositoryRequest) { value.Operation = OperationPush },
	}
	for name, mutate := range mutations {
		changed := request
		mutate(&changed)
		if target.Matches(changed) {
			t.Fatalf("accepted mismatched %s", name)
		}
	}
}

func TestRepositoryAccessEventStoresOnlyDigestedResourceIdentity(t *testing.T) {
	request := RepositoryRequest{
		Principal: RuntimePrincipal{
			TenantID: "tenant-a", UserID: "user-a", RuntimeID: "runtime-a", AuthorizationRevision: "revision-sensitive",
		},
		WorkspaceID: "workspace-sensitive", RepositoryBindingID: "repository-sensitive",
		BindingRevision: "binding-sensitive", Operation: OperationFetch,
	}
	event, err := NewRepositoryAccessEvent(
		request, RepositoryCapabilityUsed, RepositoryAccessAllowed, RepositoryAccessAuthorized,
		time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC),
	)
	if err != nil || event.Validate() != nil {
		t.Fatalf("event=%#v err=%v", event, err)
	}
	formatted := fmt.Sprintf("%#v", event)
	for _, sensitive := range []string{
		request.Principal.AuthorizationRevision, request.WorkspaceID, request.RepositoryBindingID, request.BindingRevision,
	} {
		if strings.Contains(formatted, sensitive) || strings.Contains(event.WorkspaceDigest, sensitive) ||
			strings.Contains(event.RepositoryBindingDigest, sensitive) {
			t.Fatalf("repository access event leaked %q", sensitive)
		}
	}
	event.Outcome = RepositoryAccessDenied
	if event.Validate() == nil {
		t.Fatal("capability-used event accepted a denied outcome")
	}
}

func TestCredentialFormattingCannotRevealValue(t *testing.T) {
	credential, err := NewCredential([]byte("provider-secret-token"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(credential.String(), "provider-secret-token") || strings.Contains(credential.GoString(), "provider-secret-token") {
		t.Fatal("credential formatting leaked value")
	}
	credential.Clear()
	if !credential.Empty() {
		t.Fatal("credential was not cleared")
	}
}
