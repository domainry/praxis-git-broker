package gitbroker

import (
	"database/sql"
	"strings"
	"testing"
	"time"

	ormdialect "github.com/domainry/domainry-orm/dialect"
	ormmysql "github.com/domainry/domainry-orm/mysql"
	ormpostgres "github.com/domainry/domainry-orm/postgres"
	ormsqlite "github.com/domainry/domainry-orm/sqlite"
	domain "github.com/domainry/praxis-git-broker/internal/domain/gitbroker"
	_ "modernc.org/sqlite"
)

func TestAccessAuditSchemaBuildsForEverySupportedDialect(t *testing.T) {
	tests := []struct {
		name     string
		renderer string
	}{
		{name: "sqlite", renderer: "sqlite"},
		{name: "postgres", renderer: "postgres"},
		{name: "mysql-tidb", renderer: "mysql"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			renderer, err := ormdialect.ParseRenderer(test.renderer, "", "")
			if err != nil {
				t.Fatal(err)
			}
			var statements []string
			switch test.name {
			case "sqlite":
				statements, err = accessAuditStatements(ormsqlite.NewProfile(), renderer)
			case "postgres":
				statements, err = accessAuditStatements(ormpostgres.NewProfile(), renderer)
			default:
				statements, err = accessAuditStatements(ormmysql.NewProfile(), renderer)
			}
			if err != nil || len(statements) != 2 {
				t.Fatalf("statements=%v err=%v", statements, err)
			}
			joined := strings.Join(statements, "\n")
			for _, required := range []string{
				repositoryAccessAuditTable, "authorization_revision_digest", "workspace_digest",
				"repository_binding_digest", "operation", "occurred_at_ms",
			} {
				if !strings.Contains(joined, required) {
					t.Fatalf("%s schema missing %q: %s", test.name, required, joined)
				}
			}
		})
	}
}

func TestAccessAuditPersistenceHasNoCredentialOrRepositoryPathColumns(t *testing.T) {
	database, err := sql.Open("sqlite", "file:git-access-audit?mode=memory&cache=shared")
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	renderer, err := ormdialect.ParseRenderer("sqlite", "", "")
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewAccessAuditStore(t.Context(), database, ormsqlite.NewProfile(), renderer)
	if err != nil {
		t.Fatal(err)
	}
	event, err := domain.NewRepositoryAccessEvent(
		domain.RepositoryRequest{
			Principal: domain.RuntimePrincipal{
				TenantID: "tenant-a", UserID: "user-a", RuntimeID: "runtime-a", AuthorizationRevision: "revision-a",
			},
			WorkspaceID: "workspace-a", RepositoryBindingID: "repository-a", BindingRevision: "binding-a",
			Operation: domain.OperationFetch,
		},
		domain.RepositoryCapabilityUsed, domain.RepositoryAccessAllowed, domain.RepositoryAccessAuthorized,
		time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC),
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.RecordRepositoryAccess(t.Context(), event); err != nil {
		t.Fatal(err)
	}
	rows, err := database.QueryContext(t.Context(), `PRAGMA table_info("git_broker_repository_access_events")`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var sequence int
		var name, columnType string
		var notNull, primaryKey int
		var defaultValue any
		if err := rows.Scan(&sequence, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			t.Fatal(err)
		}
		lower := strings.ToLower(name)
		for _, forbidden := range []string{"token", "secret", "credential", "repository_path", "upstream", "header", "body"} {
			if strings.Contains(lower, forbidden) {
				t.Fatalf("audit schema can persist sensitive field %q", name)
			}
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
}
