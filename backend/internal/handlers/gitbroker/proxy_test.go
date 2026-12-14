package gitbroker

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	domain "github.com/domainry/praxis-git-broker/internal/domain/gitbroker"
)

type proxyCapabilitiesStub struct {
	target         domain.RepositoryTarget
	resolveErr     error
	events         []domain.RepositoryAccessEvent
	auditErr       error
	upstreamCalled bool
	now            time.Time
}

func (stub *proxyCapabilitiesStub) Resolve(context.Context, domain.RepositoryRequest) (domain.RepositoryTarget, error) {
	return stub.target, stub.resolveErr
}

func (*proxyCapabilitiesStub) Use(context.Context, domain.RepositoryRequest, domain.RepositoryTarget) (domain.Credential, error) {
	return domain.Credential{}, nil
}

func (stub *proxyCapabilitiesStub) RecordRepositoryAccess(_ context.Context, event domain.RepositoryAccessEvent) error {
	stub.events = append(stub.events, event)
	return stub.auditErr
}

func (stub *proxyCapabilitiesStub) RoundTrip(
	context.Context,
	domain.RepositoryTarget,
	domain.Credential,
	ProxyUpstreamRequest,
) (ProxyUpstreamResponse, error) {
	stub.upstreamCalled = true
	if len(stub.events) != 1 || stub.events[0].Event != domain.RepositoryCapabilityUsed {
		return ProxyUpstreamResponse{}, errors.New("upstream called before capability-use audit")
	}
	body := strings.NewReader("ok")
	return ProxyUpstreamResponse{StatusCode: 200, ReadBody: body.Read, CloseBody: func() error { return nil }}, nil
}

func (stub *proxyCapabilitiesStub) Now() time.Time { return stub.now }

func TestProxyPersistsCapabilityUseBeforeUpstreamAccess(t *testing.T) {
	capabilities := &proxyCapabilitiesStub{
		target: validProxyTarget(), now: time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC),
	}
	response, err := Proxy(
		t.Context(), capabilities, validProxyInput(),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer response.CloseBody()
	if !capabilities.upstreamCalled || len(capabilities.events) != 1 || capabilities.events[0].Validate() != nil ||
		capabilities.events[0].Outcome != domain.RepositoryAccessAllowed {
		t.Fatalf("called=%t events=%#v", capabilities.upstreamCalled, capabilities.events)
	}
}

func TestProxyFailsClosedBeforeUpstreamWhenAuditPersistenceFails(t *testing.T) {
	capabilities := &proxyCapabilitiesStub{
		target: validProxyTarget(), auditErr: errors.New("audit unavailable"),
		now: time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC),
	}
	_, err := Proxy(
		t.Context(), capabilities, validProxyInput(),
	)
	if !errors.Is(err, domain.ErrRepositoryUnavailable) || capabilities.upstreamCalled {
		t.Fatalf("err=%v upstream_called=%t", err, capabilities.upstreamCalled)
	}
}

func TestProxyRecordsScopeMismatchWithoutChangingDenial(t *testing.T) {
	target := validProxyTarget()
	target.UserID = "user-b"
	capabilities := &proxyCapabilitiesStub{
		target: target, now: time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC),
	}
	_, err := Proxy(
		t.Context(), capabilities, validProxyInput(),
	)
	if !errors.Is(err, domain.ErrForbidden) || len(capabilities.events) != 1 ||
		capabilities.events[0].Event != domain.RepositoryAccessRejected || capabilities.events[0].Reason != domain.RepositoryAccessScopeMismatch {
		t.Fatalf("err=%v events=%#v", err, capabilities.events)
	}
}

func validProxyInput() ProxyInput {
	return ProxyInput{
		Repository: domain.RepositoryRequest{
			Principal: domain.RuntimePrincipal{
				TenantID: "tenant-a", UserID: "user-a", RuntimeID: "runtime-a", AuthorizationRevision: "revision-a",
			},
			WorkspaceID: "workspace-a", RepositoryBindingID: "repository-a", BindingRevision: "binding-a",
			Operation: domain.OperationFetch,
		},
		Upstream: ProxyUpstreamRequest{
			Method: domain.ProtocolMethodGet, Service: domain.GitServiceUploadPack, ReadBody: strings.NewReader("").Read,
		},
	}
}

func validProxyTarget() domain.RepositoryTarget {
	return domain.RepositoryTarget{
		TenantID: "tenant-a", UserID: "user-a", RuntimeID: "runtime-a", WorkspaceID: "workspace-a",
		RepositoryBindingID: "repository-a", BindingRevision: "binding-a", Access: domain.RepositoryReadOnly,
		Provider: domain.ProviderPublic, UpstreamOrigin: "https://github.com", RepositoryPath: "owner/repository.git",
	}
}
