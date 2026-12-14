package gitbroker

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"sync/atomic"
	"time"

	ormdriver "github.com/domainry/domainry-orm/driver"
	"github.com/domainry/domainry-orm/query"
	"github.com/domainry/domainry-orm/schema"
)

const replayTable = "git_broker_runtime_dpop_replays"

type ReplayStore struct {
	database    *sql.DB
	profile     ormdriver.Profile
	renderer    query.Renderer
	lastCleanup atomic.Int64
}

func NewReplayStore(ctx context.Context, database *sql.DB, profile ormdriver.Profile, renderer query.Renderer) (*ReplayStore, error) {
	if ctx == nil || database == nil || profile == nil || renderer == nil {
		return nil, errors.New("Git broker replay store dependencies are required")
	}
	table := schema.NewTable(renderer, replayTable).IfNotExists().Columns(
		schema.Column("replay_digest", schema.TextKey(64)).NotNull().ASCIIKey(),
		schema.Column("expires_at_ms", schema.BigInt()).NotNull(),
		schema.Column("consumed_at_ms", schema.BigInt()).NotNull(),
	).PrimaryKey("replay_digest")
	statement, arguments, err := table.Build()
	if err != nil {
		return nil, err
	}
	if _, err := database.ExecContext(ctx, statement, arguments...); err != nil {
		return nil, errors.New("create Git broker replay table")
	}
	return &ReplayStore{database: database, profile: profile, renderer: renderer}, nil
}

func (store *ReplayStore) Consume(ctx context.Context, key string, now, expiresAt time.Time) (bool, error) {
	if store == nil || store.database == nil || store.profile == nil || store.renderer == nil || ctx == nil || key == "" ||
		len(key) > 256 || now.IsZero() || !expiresAt.After(now) || expiresAt.Sub(now) > 2*time.Minute {
		return false, errors.New("runtime DPoP replay input is invalid")
	}
	digest := sha256.Sum256([]byte(key))
	replayDigest := hex.EncodeToString(digest[:])
	now, expiresAt = now.UTC(), expiresAt.UTC()
	transaction, err := store.profile.BeginWrite(ctx, store.database)
	if err != nil {
		return false, err
	}
	defer transaction.Rollback(ctx)
	deleteStatement, deleteArguments, err := query.NewDeleteBuilder(store.renderer, replayTable).Where(query.And(
		query.Equal("replay_digest", replayDigest), query.LessThanOrEqual("expires_at_ms", now.UnixMilli()),
	)).Build()
	if err != nil {
		return false, err
	}
	if _, err := transaction.ExecContext(ctx, deleteStatement, deleteArguments...); err != nil {
		return false, err
	}
	insertStatement, insertArguments, err := query.NewInsertBuilder(store.renderer, replayTable).
		Columns("replay_digest", "expires_at_ms", "consumed_at_ms").
		Values(replayDigest, expiresAt.UnixMilli(), now.UnixMilli()).OnConflictDoNothing("replay_digest").Build()
	if err != nil {
		return false, err
	}
	result, err := transaction.ExecContext(ctx, insertStatement, insertArguments...)
	if err != nil {
		return false, err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	if err := transaction.Commit(ctx); err != nil {
		return false, err
	}
	store.cleanup(ctx, now)
	return changed == 1, nil
}

func (store *ReplayStore) cleanup(ctx context.Context, now time.Time) {
	cutoff := now.UnixMilli()
	previous := store.lastCleanup.Load()
	if cutoff-previous < time.Minute.Milliseconds() || !store.lastCleanup.CompareAndSwap(previous, cutoff) {
		return
	}
	statement, arguments, err := query.NewDeleteBuilder(store.renderer, replayTable).
		Where(query.LessThanOrEqual("expires_at_ms", cutoff)).Build()
	if err == nil {
		_, _ = store.database.ExecContext(ctx, statement, arguments...)
	}
}
