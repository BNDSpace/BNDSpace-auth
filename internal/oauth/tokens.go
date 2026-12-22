package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strings"

	"bndspace-auth/internal/accounts"
	"bndspace-auth/internal/oauth/hydra"
	"bndspace-auth/internal/problem"
	"bndspace-auth/internal/store"
)

func claims(a accounts.Account, scopes []string) map[string]any {
	m := map[string]any{"sub": a.Sub}
	for _, scope := range scopes {
		switch scope {
		case "profile":
			m["nickname"] = a.Nickname
			m["preferred_username"] = a.Nickname
		case "email":
			if a.Email != "" {
				m["email"] = a.Email
				m["email_verified"] = a.Verified
			}
		case "identity":
			m["identity"] = a.Identity
		case "enrollment":
			if a.Identity == "student" {
				m["roster_status"] = a.RosterStatus
			}
		case "education":
			if a.Identity == "student" {
				m["grade"] = a.Grade
				m["division"] = a.Division
			}
		case "student_id":
			if a.Identity == "student" {
				m["student_id"] = a.StudentID
			}
		case "real_name":
			m["name"] = a.RealName
		}
	}
	return m
}

func authorized(ctx context.Context, q *store.Queries, v hydra.Token) (accounts.Account, error) {
	scopes := strings.Fields(v.Scope)
	if !v.Active || !slices.Contains(scopes, "openid") {
		return accounts.Account{}, problem.Denied
	}

	return accounts.Authorized(ctx, q, v.Sub, v.Client, v.Ext.Ref, scopes)
}

func (s *Service) UserInfo(ctx context.Context, token string) (map[string]any, error) {
	v, err := s.upstream.Inspect(ctx, token)
	if err != nil {
		return nil, err
	}
	if v.Use != "access_token" {
		return nil, problem.Denied
	}
	a, err := authorized(ctx, s.db.Queries, v)
	if err != nil {
		return nil, err
	}
	return claims(a, strings.Fields(v.Scope)), nil
}

func invalidGrant() (int, []byte, error) {
	return 400, []byte(`{"error":"invalid_grant"}`), nil
}

// Exchange handles the public token route. Hydra authenticates clients, enforces PKCE and
// rotates tokens. Never release a response for a stale code or a revoked grant.
func (s *Service) Exchange(ctx context.Context, f url.Values, authorization string) (int, []byte, error) {
	for _, v := range f {
		if len(v) != 1 {
			return invalidGrant()
		}
	}
	switch f.Get("grant_type") {
	case "authorization_code":
		if f.Get("code_verifier") == "" {
			return invalidGrant()
		}
		return s.exchange(ctx, s.db.Queries, f, authorization)
	case "refresh_token":
		return s.refresh(ctx, f, authorization)
	default:
		return invalidGrant()
	}
}

func (s *Service) refresh(ctx context.Context, f url.Values, authorization string) (int, []byte, error) {
	v, err := s.upstream.Inspect(ctx, f.Get("refresh_token"))
	if err != nil || v.Use != "refresh_token" || !slices.Contains(strings.Fields(v.Scope), "offline_access") {
		return invalidGrant()
	}

	// Keep the client ready through rotation without taking the global write lock.
	// Both checks use this connection and see newly committed account/grant changes.
	var status int
	var data []byte
	err = s.db.Transaction(ctx, func(q *store.Queries) error {
		if _, err := q.LockClientForRefresh(ctx, v.Client); err != nil {
			return err
		}
		if _, err := authorized(ctx, q, v); err != nil {
			return err
		}
		var err error
		status, data, err = s.exchange(ctx, q, f, authorization)
		return err
	})
	if errors.Is(err, store.ErrNotFound) || errors.Is(err, problem.Denied) {
		return invalidGrant()
	}
	if err != nil {
		return 0, nil, err
	}
	return status, data, nil
}

func (s *Service) exchange(ctx context.Context, q *store.Queries, f url.Values, authorization string) (int, []byte, error) {
	status, data, err := s.upstream.Exchange(ctx, f, authorization)
	if err != nil {
		return 0, nil, err
	}
	if status == 200 {
		var out struct {
			Access  string `json:"access_token"`
			Refresh string `json:"refresh_token"`
		}
		if json.Unmarshal(data, &out) != nil || out.Access == "" {
			return invalidGrant()
		}
		v, err := s.upstream.Inspect(ctx, out.Access)
		if err != nil || v.Use != "access_token" {
			return invalidGrant()
		}
		if _, err = authorized(ctx, q, v); err != nil {
			return invalidGrant()
		}
		if out.Refresh != "" && !slices.Contains(strings.Fields(v.Scope), "offline_access") {
			return invalidGrant()
		}
	}

	return status, data, nil
}
