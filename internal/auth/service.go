// Package auth owns account activation, local sessions and credential changes.
package auth

import (
	"context"
	"time"

	"bndspace-auth/internal/accounts"
	"bndspace-auth/internal/oauth/revocation"
	"bndspace-auth/internal/store"

	"github.com/redis/go-redis/v9"
)

type Service struct {
	accounts    *accounts.Directory
	db          *store.Queries
	revocations *revocation.Queue
	redis       *redis.Client
	secret      string
	ttl         time.Duration
	send        func(to, body string) error
}

func New(directory *accounts.Directory, db *store.Queries, revocations *revocation.Queue, cache *redis.Client, secret string, ttl time.Duration, send func(string, string) error) *Service {
	return &Service{accounts: directory, db: db, revocations: revocations, redis: cache, secret: secret, ttl: ttl, send: send}
}

type Overview struct {
	Grants   []store.ListGrantsRow
	Sessions []store.ListSessionsRow
}

func (s *Service) Overview(ctx context.Context, key string) (Overview, error) {
	a, err := s.accounts.Session(ctx, key)
	if err != nil {
		return Overview{}, err
	}
	grants, err := s.db.ListGrants(ctx, a.Sub)
	if err != nil {
		return Overview{}, err
	}
	sessions, err := s.db.ListSessions(ctx, store.ListSessionsParams{Sub: a.Sub, Digest: key})
	return Overview{Grants: grants, Sessions: sessions}, err
}
