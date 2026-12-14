package gitbroker

import (
	"context"
	"database/sql"
	"errors"

	ormdriver "github.com/domainry/domainry-orm/driver"
	"github.com/domainry/domainry-orm/query"
	"github.com/domainry/domainry-orm/schema"
	domain "github.com/domainry/praxis-git-broker/internal/domain/gitbroker"
)

const repositoryAccessAuditTable = "git_broker_repository_access_events"

type AccessAuditStore struct {
	database *sql.DB
	renderer query.Renderer
}

func NewAccessAuditStore(
	ctx context.Context,
	database *sql.DB,
	profile ormdriver.Profile,
	renderer query.Renderer,
) (*AccessAuditStore, error) {
	if ctx == nil || database == nil || profile == nil || renderer == nil {
		return nil, errors.New("Git broker access audit dependencies are required")
	}
	statements, err := accessAuditStatements(profile, renderer)
	if err != nil {
		return nil, err
	}
	for index, statement := range statements {
		if _, err := database.ExecContext(ctx, statement); err != nil {
			if index == 1 && profile.IsCreateIndexAlreadyExists(err) {
				continue
			}
			return nil, errors.New("create Git broker access audit schema")
		}
	}
	return &AccessAuditStore{database: database, renderer: renderer}, nil
}

func accessAuditStatements(profile ormdriver.Profile, renderer query.Renderer) ([]string, error) {
	if profile == nil || renderer == nil {
		return nil, errors.New("Git broker access audit schema dependencies are required")
	}
	table := schema.NewTable(renderer, repositoryAccessAuditTable).IfNotExists().Columns(
		schema.Column("event_id", schema.BigInt()).NotNull().AutoIncrement(),
		schema.Column("tenant_id", schema.TextKey(191)).NotNull(),
		schema.Column("user_id", schema.TextKey(191)).NotNull(),
		schema.Column("runtime_id", schema.TextKey(191)).NotNull(),
		schema.Column("event", schema.TextKey(191)).NotNull(),
		schema.Column("outcome", schema.TextKey(32)).NotNull(),
		schema.Column("reason", schema.TextKey(64)).NotNull(),
		schema.Column("authorization_revision_digest", schema.TextKey(64)).NotNull().ASCIIKey(),
		schema.Column("workspace_digest", schema.TextKey(64)).NotNull().ASCIIKey(),
		schema.Column("repository_binding_digest", schema.TextKey(64)).NotNull().ASCIIKey(),
		schema.Column("operation", schema.TextKey(32)).NotNull(),
		schema.Column("occurred_at_ms", schema.BigInt()).NotNull(),
	).PrimaryKey("event_id")
	statement, arguments, err := table.Build()
	if err != nil {
		return nil, err
	}
	if len(arguments) != 0 {
		return nil, errors.New("Git broker access audit schema contains bind arguments")
	}
	statements := []string{statement}
	index := profile.ApplyCreateIndex(
		schema.NewIndex(renderer, "idx_git_broker_access_owner", repositoryAccessAuditTable).
			Columns("tenant_id", "runtime_id", "occurred_at_ms"),
	)
	statement, arguments, err = index.Build()
	if err != nil {
		return nil, err
	}
	if len(arguments) != 0 {
		return nil, errors.New("Git broker access audit index contains bind arguments")
	}
	return append(statements, statement), nil
}

func (store *AccessAuditStore) RecordRepositoryAccess(ctx context.Context, event domain.RepositoryAccessEvent) error {
	if store == nil || store.database == nil || store.renderer == nil || ctx == nil || event.Validate() != nil {
		return domain.ErrInvalid
	}
	statement, arguments, err := query.NewInsertBuilder(store.renderer, repositoryAccessAuditTable).
		Columns(
			"tenant_id", "user_id", "runtime_id", "event", "outcome", "reason",
			"authorization_revision_digest", "workspace_digest", "repository_binding_digest", "operation", "occurred_at_ms",
		).
		Values(
			event.TenantID, event.UserID, event.RuntimeID, string(event.Event), string(event.Outcome), string(event.Reason),
			event.AuthorizationRevisionDigest, event.WorkspaceDigest, event.RepositoryBindingDigest,
			string(event.Operation), event.OccurredAt.UTC().UnixMilli(),
		).
		Build()
	if err != nil {
		return err
	}
	result, err := store.database.ExecContext(ctx, statement, arguments...)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil || changed != 1 {
		return errors.New("Git broker access audit was not persisted")
	}
	return nil
}
