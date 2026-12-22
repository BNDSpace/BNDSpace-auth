package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var ErrNotFound = pgx.ErrNoRows

func IsDuplicate(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && pg.Code == "23505"
}

func IsLocked(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && pg.Code == "55P03"
}

// CommitRolledBack is for errors returned by COMMIT itself. A dropped
// connection after sending COMMIT does not establish the transaction outcome.
func CommitRolledBack(err error) bool {
	var pg *pgconn.PgError
	return errors.Is(err, pgx.ErrTxCommitRollback) || pgconn.SafeToRetry(err) ||
		(errors.As(err, &pg) && pg.Severity == "ERROR" && pg.Code != "40003" && pg.Code != "08007")
}

type Database struct {
	*Queries
	pool *pgxpool.Pool
}

func Open(pool *pgxpool.Pool) *Database {
	return &Database{Queries: New(pool), pool: pool}
}

func (db *Database) Transaction(ctx context.Context, fn func(*Queries) error) error {
	tx, err := db.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())
	if err = fn(New(tx)); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// Serialize eligibility changes, roster commits and grant issuance across web
// and CLI processes. READ COMMITTED sees the winner after waiting for the lock.
func (db *Database) Serialized(ctx context.Context, fn func(*Queries) error) error {
	return db.Transaction(ctx, func(q *Queries) error {
		if _, err := q.db.Exec(ctx, "SELECT pg_advisory_xact_lock(741523)"); err != nil {
			return err
		}
		return fn(q)
	})
}
