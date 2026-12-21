package accounts

import (
	"context"

	"bndspace-auth/internal/problem"
	"bndspace-auth/internal/store"
)

// A Change exists only for the duration of one transaction. All writes,
// including audit and revocation records, must use its transaction-bound Q.
type Change struct {
	Q     *store.Queries
	User  Account
	Actor string
	ctx   context.Context
}

func (d *Directory) Anonymous(ctx context.Context, fn func(*Change) error) error {
	return d.db.Serialized(ctx, func(q *store.Queries) error {
		return fn(&Change{Q: q, ctx: ctx, Actor: "self"})
	})
}

// Write resolves the actor after acquiring the transaction lock. Never rely
// on the earlier HTTP session snapshot when applying a change.
func (d *Directory) Write(ctx context.Context, key string, fn func(*Change) error) error {
	if key == "" {
		return problem.Denied
	}
	return d.db.Serialized(ctx, func(q *store.Queries) error {
		row, err := q.Session(ctx, versions(), key)
		if err != nil {
			return err
		}
		return fn(&Change{Q: q, ctx: ctx, User: Account(row), Actor: row.Sub})
	})
}

func (d *Directory) Manage(ctx context.Context, key string, fn func(*Change) error) error {
	return d.Write(ctx, key, func(t *Change) error {
		if !t.User.Manager() {
			return problem.Denied
		}
		return fn(t)
	})
}

func (t *Change) Lookup(sub string) (Account, error) {
	a, err := t.Q.AccountByID(t.ctx, versions(), sub)
	return Account(a), err
}

func (t *Change) Audit(target, action, reason string, fields ...string) error {
	if len(reason) > 512 {
		return problem.Invalid
	}
	return t.Q.WriteAudit(t.ctx, store.WriteAuditParams{Actor: t.Actor, Target: target, Action: action, Reason: reason, Fields: append([]string{}, fields...)})
}
