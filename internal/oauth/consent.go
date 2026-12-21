package oauth

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"strings"

	"bndspace-auth/internal/accounts"
	"bndspace-auth/internal/oauth/hydra"
	"bndspace-auth/internal/problem"
	"bndspace-auth/internal/store"
)

type Grant = store.GetGrantRow
type Consent struct {
	Client store.Client
	Scopes []string
	Ask    bool
}

func needsConsent(trusted bool, g Grant, scopes, prompt []string) bool {
	if slices.Contains(prompt, "consent") {
		return true
	}
	if slices.Contains(scopes, "offline_access") && !covers(g.OfflineApproved, scopes) {
		return true
	}
	return !trusted && !covers(g.Approved, scopes)
}

func allowed(ctx context.Context, t *accounts.Change, c hydra.Challenge, login bool) (store.Client, error) {
	client, err := t.Q.GetClient(ctx, c.Client.ID)
	if err != nil {
		return client, err
	}
	if !t.User.Eligible() || !client.Enabled || !slices.Contains(c.Scope, "openid") || !covers(client.Scopes, c.Scope) ||
		(c.Subject != "" && c.Subject != t.Actor) || (!login && c.Subject == "") {
		return client, problem.Denied
	}

	blocked, err := t.Q.RevocationPending(ctx, store.RevocationPendingParams{Sub: t.Actor, ClientID: client.ID, Sid: c.Session, LoginSid: c.LoginSession})
	if err != nil {
		return client, err
	}
	if blocked {
		return client, problem.Key("errors.revoking")
	}
	return client, nil
}

func (s *Service) SSO(ctx context.Context, key, code string, fresh bool) (string, error) {
	c, err := s.upstream.Challenge(ctx, "login", code)
	if err != nil {
		return "", err
	}
	u, err := url.Parse(c.URL)
	if err != nil {
		return "", problem.Invalid
	}
	if !fresh && !c.Skip && (slices.Contains(strings.Fields(u.Query().Get("prompt")), "login") || u.Query().Has("max_age")) {
		return "", problem.Reauth
	}
	var next string
	err = s.accounts.Write(ctx, key, func(t *accounts.Change) error {
		if _, err := allowed(ctx, t, c, true); err != nil {
			return err
		}
		if c.Session != "" {
			if err := link(ctx, t, c.Session, key); err != nil {
				return err
			}
		}
		next, err = s.upstream.AcceptLogin(ctx, code, t.Actor, s.ttlSeconds)
		return err
	})
	return next, err
}

func link(ctx context.Context, t *accounts.Change, sid, key string) error {
	n, err := t.Q.LinkLoginSession(ctx, store.LinkLoginSessionParams{Sid: sid, SessionDigest: key})
	if err != nil {
		return err
	}
	if n != 1 {
		return problem.Reauth
	}
	return nil
}

func (s *Service) Consent(ctx context.Context, key, code, decision string) (view Consent, next string, err error) {
	c, err := s.upstream.Challenge(ctx, "consent", code)
	if err != nil {
		return
	}
	u, err := url.Parse(c.URL)
	if err != nil {
		return
	}
	prompt := strings.Fields(u.Query().Get("prompt"))
	err = s.accounts.Write(ctx, key, func(t *accounts.Change) error {
		client, err := allowed(ctx, t, c, false)
		if err != nil {
			return err
		}
		if c.LoginSession != "" {
			if err = link(ctx, t, c.LoginSession, key); err != nil {
				return err
			}
		}

		g, err := t.Q.GetGrant(ctx, store.GetGrantParams{Sub: t.Actor, ClientID: client.ID})
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		ask := needsConsent(client.Trusted, g, c.Scope, prompt)
		if decision == "deny" || (ask && slices.Contains(prompt, "none")) {
			message := "access_denied"
			if decision != "deny" {
				message = "consent_required"
			}
			next, err = s.upstream.RejectConsent(ctx, code, message)
			return err
		}
		if ask && decision != "accept" {
			view = Consent{client, c.Scope, true}
			return nil
		}
		if decision == "accept" {
			g.Approved = union(g.Approved, c.Scope)
			if slices.Contains(c.Scope, "offline_access") {
				g.OfflineApproved = union(g.OfflineApproved, c.Scope)
			}
		}

		ref, err := t.Q.SaveGrant(ctx, store.SaveGrantParams{
			Sub: t.Actor, ClientID: client.ID, Scopes: union(g.Scopes, c.Scope),
			Approved: union(nil, g.Approved), OfflineApproved: union(nil, g.OfflineApproved),
		})
		if err != nil {
			return err
		}
		if err = t.Audit(t.Actor, "grant."+client.ID, "", c.Scope...); err != nil {
			return err
		}
		next, err = s.upstream.AcceptConsent(ctx, code, c.Scope, ref)
		return err
	})
	return
}

func (s *Service) Revoke(ctx context.Context, key, id string) error {
	err := s.accounts.Write(ctx, key, func(t *accounts.Change) error {
		if err := t.Q.RevokeGrant(ctx, store.RevokeGrantParams{Sub: t.Actor, ClientID: id}); err != nil {
			return err
		}
		return t.Audit(t.Actor, "grant.revoke", "", id)
	})
	if err == nil {
		s.revocations.Drain(ctx)
	}
	return err
}
