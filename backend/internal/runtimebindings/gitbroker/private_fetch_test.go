package gitbroker

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	domain "github.com/domainry/praxis-git-broker/internal/domain/gitbroker"
	handlers "github.com/domainry/praxis-git-broker/internal/handlers/gitbroker"
)

type fetchFixture struct {
	target   domain.RepositoryTarget
	endpoint string
	upstream *Upstream
}

func (f fetchFixture) Resolve(context.Context, domain.RepositoryRequest) (domain.RepositoryTarget, error) {
	return f.target, nil
}
func (f fetchFixture) Use(_ context.Context, in domain.RepositoryRequest, target domain.RepositoryTarget) (domain.Credential, error) {
	if !target.Matches(in) || target.CredentialGrantID != "grant-"+in.RepositoryBindingID {
		return domain.Credential{}, domain.ErrForbidden
	}
	return domain.NewCredential([]byte("private-test-token"))
}
func (fetchFixture) RecordRepositoryAccess(context.Context, domain.RepositoryAccessEvent) error {
	return nil
}
func (fetchFixture) Now() time.Time { return time.Now().UTC() }
func (f fetchFixture) RoundTrip(ctx context.Context, target domain.RepositoryTarget, credential domain.Credential, in handlers.ProxyUpstreamRequest) (handlers.ProxyUpstreamResponse, error) {
	origin, _ := url.Parse(f.endpoint)
	return f.upstream.exchange(ctx, http.DefaultTransport, origin, target, credential, in)
}

func TestPrivateFetchThroughBroker(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("requires git")
	}
	root := t.TempDir()
	run := func(args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), git, args...)
		cmd.Dir = root
		cmd.Env = []string{"HOME=" + root, "PATH=" + os.Getenv("PATH"), "GIT_CONFIG_GLOBAL=" + os.DevNull, "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0"}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatal(err, string(out))
		}
		return strings.TrimSpace(string(out))
	}
	backend := filepath.Join(run("--exec-path"), "git-http-backend")
	if _, err := os.Stat(backend); err != nil {
		t.Skip("requires git-http-backend")
	}
	handler := &cgi.Handler{Path: backend, Env: []string{"GIT_PROJECT_ROOT=" + root, "GIT_HTTP_EXPORT_ALL=1"}}
	private := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user != "x-access-token" || pass != "private-test-token" {
			w.WriteHeader(403)
			return
		}
		// CGI needs a known length, while the Broker streams pack requests.
		if r.ContentLength < 0 {
			data, err := io.ReadAll(r.Body)
			if err != nil {
				w.WriteHeader(400)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(data))
			r.ContentLength = int64(len(data))
			r.TransferEncoding = nil
		}
		handler.ServeHTTP(w, r)
	}))
	defer private.Close()
	upstream, err := NewUpstream(UpstreamConfig{MaximumResponseBytes: 1 << 24})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"one", "two"} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(root, "org", name+".git")
			run("init", "-q", "-b", "main", dir)
			commit := func(content string) {
				if err := os.WriteFile(filepath.Join(dir, "identity"), []byte(content), 0600); err != nil {
					t.Fatal(err)
				}
				run("-C", dir, "add", "identity")
				run("-C", dir, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-qm", "update")
			}
			commit(name)
			f := fetchFixture{upstream: upstream, endpoint: private.URL, target: domain.RepositoryTarget{
				TenantID: "tenant-a", UserID: "user-a", RuntimeID: "runtime-a", WorkspaceID: "workspace-a", RepositoryBindingID: name,
				BindingRevision: "binding-a", Access: domain.RepositoryReadOnly, Provider: domain.ProviderGitHub, UpstreamOrigin: "https://github.com",
				RepositoryPath: "org/" + name, ConnectionID: "github-main", ConnectionRevision: "revision-a", CredentialSecretID: "secret-a", CredentialGrantID: "grant-" + name}}
			bridge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				result, err := handlers.Proxy(r.Context(), f, handlers.ProxyInput{
					Repository: domain.RepositoryRequest{Principal: domain.RuntimePrincipal{TenantID: "tenant-a", UserID: "user-a", RuntimeID: "runtime-a", AuthorizationRevision: "revision-a"},
						WorkspaceID: "workspace-a", RepositoryBindingID: name, BindingRevision: "binding-a", Operation: domain.OperationFetch},
					Upstream: handlers.ProxyUpstreamRequest{Method: domain.ProtocolMethod(r.Method), Service: domain.GitServiceUploadPack, RequestHeader: r.Header, ReadBody: r.Body.Read}})
				if err != nil {
					t.Error(err)
					w.WriteHeader(502)
					return
				}
				defer result.CloseBody()
				for key, values := range result.Header {
					w.Header()[key] = values
				}
				w.WriteHeader(result.StatusCode)
				_, _ = io.Copy(w, bodyReader(result.ReadBody))
			}))
			defer bridge.Close()
			run("clone", "-q", bridge.URL+"/"+name, name)
			if run("-C", name, "show", "HEAD:identity") != name {
				t.Fatal("wrong checkout")
			}
			commit(name + "-updated")
			run("-C", name, "fetch", "-q", "origin", "main")
			if run("-C", name, "show", "FETCH_HEAD:identity") != name+"-updated" {
				t.Fatal("stale fetch")
			}
		})
	}
}
