// Package revocation coordinates local invalidation and deferred Hydra cleanup.
package revocation

import (
	"context"
	"time"

	"bndspace-auth/internal/accounts"
	"bndspace-auth/internal/oauth/hydra"
	"bndspace-auth/internal/store"
)

type Queue struct {
	db       *store.Database
	upstream *hydra.Client
}

func New(db *store.Database, upstream *hydra.Client) *Queue {
	return &Queue{db: db, upstream: upstream}
}

// Policy is applied in the same transaction as the triggering change.
// KeepSession is a session digest, never the cookie value.
type Policy struct {
	KeepSession     string
	KeepAllSessions bool
	ForgetGrants    bool
}

func Invalidate(ctx context.Context, t *accounts.Change, sub string, policy Policy) error {
	q := t.Q
	if !policy.KeepAllSessions {
		if err := q.EndSessionsExcept(ctx, store.EndSessionsExceptParams{Sub: sub, Keep: policy.KeepSession}); err != nil {
			return err
		}
	}
	if err := q.QueueLogin(ctx, sub); err != nil {
		return err
	}
	if err := q.UnlinkSessions(ctx, sub); err != nil {
		return err
	}
	if err := q.QueueGrants(ctx, sub); err != nil {
		return err
	}
	if policy.ForgetGrants {
		return q.ForgetGrants(ctx, sub)
	}
	// Preserve consent but make tokens and outstanding codes obsolete.
	return q.RotateGrantRefs(ctx, sub)
}

// Claim a single job with SKIP LOCKED. Its pending record blocks new consents
// until the upstream deletion has completed and this transaction commits.
func (r *Queue) drainOne(ctx context.Context) error {
	return r.db.Transaction(ctx, func(q *store.Queries) error {
		job, err := q.ClaimRevocation(ctx)
		if err != nil {
			return err
		}
		if err = r.upstream.Revoke(ctx, job.Kind, job.AccountID, job.Target); err != nil {
			return q.RetryRevocation(ctx, job.ID)
		}
		return q.CompleteRevocation(ctx, job.ID)
	})
}

func (s *Queue) Drain(parent context.Context) {
	ctx, cancel := context.WithTimeout(parent, 6*time.Second)
	defer cancel()
	for i := 0; i < 32; i++ {
		if s.drainOne(ctx) != nil {
			return
		}
	}
}
