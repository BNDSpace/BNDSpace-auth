package oauth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"bndspace-auth/internal/accounts"
	"bndspace-auth/internal/oauth/hydra"
	"bndspace-auth/internal/store"
)

// RetryClientSync processes one due revision per tick. A failed operation that
// issues a one-time secret requires an interactive save instead.
func (s *Service) RetryClientSync(ctx context.Context) {
	_, err := s.syncClient(ctx, store.ClaimClientSyncParams{}, "")
	if err != nil && !errors.Is(err, store.ErrNotFound) && ctx.Err() == nil {
		slog.Warn("Client synchronization pending")
	}
}

func auditRotation(ctx context.Context, q *store.Queries, actor, id string, revision int64, result string) error {
	action := "client.rotate"
	if result == "pending" {
		action = "client.rotate.request"
	}
	return q.WriteAudit(ctx, store.WriteAuditParams{
		Actor: actor, Target: id, Action: action, Result: result,
		Fields: []string{fmt.Sprintf("revision:%d", revision)},
	})
}

// Hold only the selected client row while publishing the committed revision.
// A failed or interrupted publish leaves the client pending, including when
// Hydra accepted the request but the local commit failed.
func (s *Service) syncClient(ctx context.Context, claim store.ClaimClientSyncParams, actor string) (string, error) {
	var secret string
	var publishErr error
	err := s.db.Transaction(ctx, func(q *store.Queries) error {
		c, err := q.ClaimClientSync(ctx, claim)
		if err != nil {
			return err
		}
		if !c.Public && (c.SyncState == "create" || c.SyncState == "rotate") {
			secret = accounts.Random()
		}
		publishErr = s.upstream.SaveClient(ctx, hydra.Registration{
			ID: c.ID, Name: c.Name, Public: c.Public, Redirects: c.Redirects, Scopes: c.Scopes,
			Secret: secret, RegistrationID: c.RegistrationID,
		}, c.SyncState == "create")
		if c.SyncState == "rotate" {
			// A lost response cannot establish whether Hydra applied the rotation.
			result := "success"
			if publishErr != nil {
				result = "unconfirmed"
			}
			if err := auditRotation(ctx, q, actor, c.ID, c.Revision, result); err != nil {
				return err
			}
		}
		if errors.Is(publishErr, hydra.ErrClientMissing) {
			return q.RequireClientRegistration(ctx, c.ID)
		}
		if publishErr != nil {
			return q.ScheduleClientSyncRetry(ctx, c.ID)
		}
		return q.CompleteClientSync(ctx, c.ID)
	})
	if err != nil {
		return "", err
	}
	if publishErr != nil {
		return "", publishErr
	}
	return secret, nil
}
