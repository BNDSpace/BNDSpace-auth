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
	// Only a live token names its client. Charging an unproven client ID would
	// let anyone use up another application's limit.
	if err = s.quota(ctx, v.Client, v.Sub); err != nil {
		return nil, err
	}
	a, err := authorized(ctx, s.db.Queries, v)
	if err != nil {
		return nil, err
	}
	return claims(a, strings.Fields(v.Scope)), nil
}

// An application drops its tokens on invalid_grant. Only answer that when the
// token was judged, and never because Hydra or PostgreSQL was unavailable.
func refuse(err error) (int, []byte, error) {
	if err != nil && problem.Classify(err) == problem.Unavailable {
		return 0, nil, err
	}
	return invalidGrant()
}

func invalidGrant() (int, []byte, error) {
	return 400, []byte(`{"error":"invalid_grant"}`), nil
}

// Unconfirmed reports an outage after a code or refresh token was sent to Hydra.
// Hydra may have used it up, and the replacement is withheld.
type Unconfirmed struct{ Err error }

func (e Unconfirmed) Error() string { return "unconfirmed token exchange: " + e.Err.Error() }
func (e Unconfirmed) Unwrap() error { return e.Err }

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
		status, data, err := s.exchange(ctx, s.db.Queries, f, authorization)
		if err != nil {
			return 0, nil, Unconfirmed{err}
		}
		return status, data, nil
	case "refresh_token":
		return s.refresh(ctx, f, authorization)
	default:
		return invalidGrant()
	}
}

func (s *Service) refresh(ctx context.Context, f url.Values, authorization string) (int, []byte, error) {
	v, err := s.upstream.Inspect(ctx, f.Get("refresh_token"))
	if err != nil {
		return refuse(err)
	}
	if v.Use != "refresh_token" || !slices.Contains(strings.Fields(v.Scope), "offline_access") {
		return invalidGrant()
	}
	// Refuse before Hydra rotates the token, or the client would lose it.
	if err = s.quota(ctx, v.Client, v.Sub); err != nil {
		return 0, nil, err
	}

	// Keep the client ready through rotation without taking the global write lock.
	// Both checks use this connection and see newly committed account/grant changes.
	var status int
	var data []byte
	sent := false
	err = s.db.Transaction(ctx, func(q *store.Queries) error {
		if _, err := q.LockClientForRefresh(ctx, v.Client); err != nil {
			return err
		}
		if _, err := authorized(ctx, q, v); err != nil {
			return err
		}
		var err error
		sent = true
		status, data, err = s.exchange(ctx, q, f, authorization)
		return err
	})
	if errors.Is(err, store.ErrNotFound) || errors.Is(err, problem.Denied) {
		return invalidGrant()
	}
	// This includes a failed commit, which also withholds the new token.
	if err != nil && sent {
		return 0, nil, Unconfirmed{err}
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
		if json.Unmarshal(data, &out) != nil || out.Access == "" ||
			(f.Get("grant_type") == "refresh_token" && out.Refresh == "") {
			return 0, nil, problem.Unavailable
		}
		v, err := s.upstream.Inspect(ctx, out.Access)
		if err != nil || v.Use != "access_token" {
			return refuse(err)
		}
		if _, err = authorized(ctx, q, v); err != nil {
			return refuse(err)
		}
		if out.Refresh != "" && !slices.Contains(strings.Fields(v.Scope), "offline_access") {
			return invalidGrant()
		}
	}

	return status, data, nil
}
