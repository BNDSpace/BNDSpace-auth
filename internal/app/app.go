// Package app wires the modules shared by HTTP, CLI and background jobs.
package app

import (
	"context"
	"time"

	"bndspace-auth/internal/accounts"
	"bndspace-auth/internal/admin"
	"bndspace-auth/internal/auth"
	"bndspace-auth/internal/oauth"
	"bndspace-auth/internal/oauth/revocation"
	"bndspace-auth/internal/roster"
	"bndspace-auth/internal/store"

	"github.com/jackc/pgx/v5/pgxpool"
)

type App struct {
	Origin      string
	TTL         time.Duration
	Accounts    *accounts.Directory
	Admin       *admin.Service
	Auth        *auth.Service
	Roster      *roster.Service
	OAuth       *oauth.Service
	Revocations *revocation.Queue
	db          *store.Queries
}

func New(pool *pgxpool.Pool, c *Config) *App {
	db := store.Open(pool)
	directory := accounts.New(db)
	revocations := revocation.New(db, c.Hydra)
	return &App{
		Origin: c.Origin, TTL: c.TTL, Accounts: directory, Revocations: revocations, db: db.Queries,
		Admin:  admin.New(directory, db.Queries, revocations, c.Origin, c.Send),
		Auth:   auth.New(directory, db.Queries, revocations, c.Redis, c.Secret, c.TTL, c.Send),
		Roster: roster.New(directory, db.Queries),
		OAuth:  oauth.New(directory, db, c.Hydra, revocations, int(c.TTL.Seconds())),
	}
}

func (s *App) Worker(ctx context.Context) {
	retry := time.NewTicker(3 * time.Second)
	defer retry.Stop()
	clean := time.NewTicker(10 * time.Minute)
	defer clean.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-retry.C:
			s.Revocations.Drain(ctx)
			s.OAuth.RetryClientSync(ctx)
		case <-clean.C:
			s.db.CleanResets(ctx)
			s.db.CleanSessions(ctx)
			s.db.CleanInvitations(ctx)
		}
	}
}
