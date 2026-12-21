package oauth

import (
	"context"
	"encoding/json"
	"net/url"
	"slices"
	"strings"

	"bndspace-auth/internal/accounts"
	"bndspace-auth/internal/oauth/hydra"
	"bndspace-auth/internal/problem"
)

func claims(a accounts.Account, scopes []string) map[string]any {
	m := map[string]any{"sub": a.Sub}
	for _, scope := range scopes {
		switch scope {
		case "profile":
			m["nickname"] = a.Nick
			m["preferred_username"] = a.Nick
		case "email":
			if a.Email != "" {
				m["email"] = a.Email
				m["email_verified"] = a.Verified
			}
		case "identity":
			m["identity"] = a.Identity
		case "enrollment":
			if a.Identity == "student" {
				m["roster_status"] = a.Enrollment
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
			m["name"] = a.Name
		}
	}
	return m
}

func (s *Service) authorized(ctx context.Context, v hydra.Token) (accounts.Account, error) {
	scopes := strings.Fields(v.Scope)
	if !v.Active || !slices.Contains(scopes, "openid") {
		return accounts.Account{}, problem.Denied
	}

	return s.accounts.Authorized(ctx, v.Sub, v.Client, v.Ext.Ref, scopes)
}

func (s *Service) UserInfo(ctx context.Context, token string) (map[string]any, error) {
	v, err := s.upstream.Inspect(ctx, token)
	if err != nil {
		return nil, err
	}
	if v.Use != "access_token" {
		return nil, problem.Denied
	}
	a, err := s.authorized(ctx, v)
	if err != nil {
		return nil, err
	}
	return claims(a, strings.Fields(v.Scope)), nil
}

// Exchange handles the public token route. Hydra authenticates clients, enforces PKCE and
// rotates tokens. Never release a response for a stale code or a revoked grant.
func (s *Service) Exchange(ctx context.Context, f url.Values, authorization string) (int, []byte, error) {
	fail := func() (int, []byte, error) { return 400, []byte(`{"error":"invalid_grant"}`), nil }
	for _, v := range f {
		if len(v) != 1 {
			return fail()
		}
	}
	switch f.Get("grant_type") {
	case "authorization_code":
		if f.Get("code_verifier") == "" {
			return fail()
		}
	case "refresh_token":
		v, err := s.upstream.Inspect(ctx, f.Get("refresh_token"))
		if err != nil || v.Use != "refresh_token" || !slices.Contains(strings.Fields(v.Scope), "offline_access") {
			return fail()
		}
		if _, err = s.authorized(ctx, v); err != nil {
			return fail()
		}
	default:
		return fail()
	}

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
			return fail()
		}
		v, err := s.upstream.Inspect(ctx, out.Access)
		if err != nil || v.Use != "access_token" {
			return fail()
		}
		if _, err = s.authorized(ctx, v); err != nil {
			return fail()
		}
		if out.Refresh != "" && !slices.Contains(strings.Fields(v.Scope), "offline_access") {
			return fail()
		}
	}

	return status, data, nil
}
