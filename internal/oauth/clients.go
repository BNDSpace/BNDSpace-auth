package oauth

import (
	"context"
	"errors"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"bndspace-auth/internal/accounts"
	"bndspace-auth/internal/oauth/hydra"
	"bndspace-auth/internal/oauth/revocation"
	"bndspace-auth/internal/problem"
	"bndspace-auth/internal/store"
)

type Service struct {
	accounts    *accounts.Directory
	db          *store.Database
	upstream    *hydra.Client
	revocations *revocation.Queue
	ttlSeconds  int
	quota       func(ctx context.Context, client, sub string) error
}

func New(directory *accounts.Directory, q *store.Database, upstream *hydra.Client, revocations *revocation.Queue, ttlSeconds int, quota func(ctx context.Context, client, sub string) error) *Service {
	return &Service{accounts: directory, db: q, upstream: upstream, revocations: revocations, ttlSeconds: ttlSeconds, quota: quota}
}

// ClientConfig contains only user-supplied registration fields.
// The persisted revision and sync state belong to the publication workflow.
type ClientConfig struct {
	ID, Name          string
	Public            bool
	Redirects, Scopes []string
	Trusted, Enabled  bool
}

func (s *Service) Clients(ctx context.Context, viewer accounts.Account, id string) ([]store.ClientsRow, store.ClientsRow, error) {
	if !viewer.Developer() {
		return nil, store.ClientsRow{}, problem.Denied
	}
	list, err := s.db.Clients(ctx)
	if err != nil {
		return nil, store.ClientsRow{}, err
	}
	if id == "" {
		return list, store.ClientsRow{Enabled: true}, nil
	}
	for _, c := range list {
		if c.ID == id {
			return list, c, nil
		}
	}
	return nil, store.ClientsRow{}, problem.Expired
}

var ScopeNames = map[string]string{
	"openid": "scope.openid", "profile": "scope.profile", "email": "scope.email", "identity": "scope.identity",
	"enrollment": "scope.enrollment", "education": "scope.education", "student_id": "scope.student_id", "real_name": "scope.real_name",
	"offline_access": "scope.offline_access",
}

func covers(allowed, requested []string) bool {
	for _, v := range requested {
		if !slices.Contains(allowed, v) {
			return false
		}
	}
	return true
}

func union(a, b []string) []string {
	c := append([]string{}, a...)
	for _, v := range b {
		if !slices.Contains(c, v) {
			c = append(c, v)
		}
	}
	return c
}

var clientID = regexp.MustCompile(`^[a-zA-Z0-9_-]{2,64}$`)

func validateClient(c ClientConfig) error {
	if !clientID.MatchString(c.ID) || !accounts.ValidName(c.Name) || len(c.Redirects) == 0 || !slices.Contains(c.Scopes, "openid") {
		return problem.Invalid
	}
	for _, sc := range c.Scopes {
		if ScopeNames[sc] == "" {
			return problem.Invalid
		}
	}
	for _, uri := range c.Redirects {
		u, err := url.Parse(uri)
		if err != nil || u.Hostname() == "" || u.User != nil || strings.ContainsAny(uri, "#*") ||
			(u.Scheme != "https" && !(u.Scheme == "http" && slices.Contains([]string{"localhost", "127.0.0.1", "::1"}, u.Hostname()))) {
			return problem.Invalid
		}
	}
	return nil
}

func (s *Service) SaveClient(ctx context.Context, key string, c ClientConfig, rotate bool) (string, error) {
	c.Scopes = union([]string{"openid"}, c.Scopes)
	if err := validateClient(c); err != nil {
		return "", err
	}
	var revision int64
	var actor string
	err := s.accounts.Manage(ctx, key, func(t *accounts.Change) error {
		if !t.User.Developer() {
			return problem.Denied
		}
		actor = t.Actor
		old, err := t.Q.ClientForEdit(ctx, c.ID)
		create := errors.Is(err, store.ErrNotFound)
		if store.IsLocked(err) {
			return problem.Key("errors.clientBusy")
		}
		if err != nil && !create {
			return err
		}
		if !create && old.Public != c.Public {
			return problem.Key("errors.clientType")
		}

		// Resaving a failed create or rotation must still issue a secret to the developer.
		state := "update"
		if create || old.SyncState == "create" {
			state = "create"
		} else if !c.Public && (rotate || old.SyncState == "rotate") {
			state = "rotate"
		}
		revision, err = t.Q.SaveClient(ctx, store.SaveClientParams{
			ID: c.ID, Name: c.Name, Public: c.Public, Redirects: c.Redirects, Scopes: c.Scopes,
			Trusted: c.Trusted, Enabled: c.Enabled, SyncState: state,
		})
		if err != nil {
			return err
		}
		if err = t.Q.RevokeIncompatibleGrants(ctx, store.RevokeIncompatibleGrantsParams{ClientID: c.ID, Enabled: c.Enabled, Scopes: c.Scopes}); err != nil {
			return err
		}
		if err = t.Audit(c.ID, "client.save", "scopes", "trusted", "enabled", "redirects"); err != nil {
			return err
		}
		if state == "rotate" {
			return auditRotation(ctx, t.Q, actor, c.ID, revision, "pending")
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	secret, err := s.syncClient(ctx, store.ClaimClientSyncParams{ID: c.ID, Revision: revision}, actor)
	s.revocations.Drain(ctx)
	if errors.Is(err, hydra.ErrClientMissing) {
		return "", problem.Key("errors.clientMissing")
	}
	if err != nil {
		return "", problem.Key("errors.clientPending")
	}
	return secret, nil
}
