package oauth

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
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
	// ReturnOrigins lists where the browser may be sent after the decision.
	ReturnOrigins []string
}

// Only a plain ASCII host may reach the CSP header. URL parsing alone would
// accept delimiters such as ";", which could add a directive.
var originHost = regexp.MustCompile(`^[a-zA-Z0-9.-]+(:[0-9]+)?$`)

// returnOrigins names where Hydra can send the browser for this request. It
// has already matched redirect_uri to the registration, and it lets loopback
// clients choose a port, so the requested URI is more exact than the list.
// Hydra cannot finish an OpenID request whose URL lacks redirect_uri.
func returnOrigins(c hydra.Challenge) []string {
	request, err := url.Parse(c.URL)
	if err != nil {
		return nil
	}
	u, err := url.Parse(request.Query().Get("redirect_uri"))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || !originHost.MatchString(u.Host) {
		return nil
	}
	return []string{u.Scheme + "://" + u.Host}
}

// LoginReturnOrigins is for forms shown before SSO can run. Without a login
// challenge, no application is waiting. A failed lookup must stop the page: the
// browser would keep a policy that blocks the application after Hydra recovers.
// An expired challenge can never reach the application, so it adds no origin.
func (s *Service) LoginReturnOrigins(ctx context.Context, loginChallenge string) ([]string, error) {
	if loginChallenge == "" {
		return nil, nil
	}
	c, err := s.upstream.Challenge(ctx, "login", loginChallenge)
	if err == problem.Expired {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return returnOrigins(c), nil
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
	if !t.User.Eligible() || !client.Enabled || client.SyncState != "ready" || !slices.Contains(c.Scope, "openid") || !covers(client.Scopes, c.Scope) ||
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

// A decision spans two short local transactions. Never return a Hydra
// redirect if the client, session or grant changed while it was in flight.
type decisionState struct {
	sub, sid string
	client   store.Client
	grant    Grant
}

func (s *Service) prepare(ctx context.Context, key string, c hydra.Challenge, login bool) (decisionState, error) {
	var state decisionState
	err := s.accounts.Write(ctx, key, func(t *accounts.Change) error {
		client, err := allowed(ctx, t, c, login)
		if err != nil {
			return err
		}
		state = decisionState{sub: t.Actor, client: client, sid: c.Session}
		if !login {
			state.sid = c.LoginSession
			state.grant, err = currentGrant(ctx, t, client.ID)
			if err != nil {
				return err
			}
		}
		if state.sid != "" {
			n, err := t.Q.LinkLoginSession(ctx, store.LinkLoginSessionParams{Sid: state.sid, SessionDigest: key})
			if err != nil {
				return err
			}
			if n != 1 {
				return problem.Reauth
			}
		}
		return nil
	})
	return state, err
}

func currentGrant(ctx context.Context, t *accounts.Change, clientID string) (Grant, error) {
	g, err := t.Q.GetGrant(ctx, store.GetGrantParams{Sub: t.Actor, ClientID: clientID})
	if errors.Is(err, store.ErrNotFound) {
		return Grant{}, nil
	}
	return g, err
}

func (d decisionState) recheck(ctx context.Context, t *accounts.Change, key string, c hydra.Challenge, login bool) error {
	client, err := allowed(ctx, t, c, login)
	if err != nil {
		return err
	}
	if t.Actor != d.sub || client.Revision != d.client.Revision {
		return problem.Reauth
	}
	if d.sid != "" {
		linked, err := t.Q.LoginSessionLinked(ctx, store.LoginSessionLinkedParams{Sid: d.sid, SessionDigest: key})
		if err != nil {
			return err
		}
		if !linked {
			return problem.Reauth
		}
	}
	return nil
}

// SSO returns the next redirect. With problem.Reauth it instead returns the
// origins that the new login form must allow. With problem.Restart the
// challenge cannot be completed. Other unavailable errors can be retried.
func (s *Service) SSO(ctx context.Context, key, code string, fresh bool) (string, []string, error) {
	c, err := s.upstream.Challenge(ctx, "login", code)
	if err != nil {
		return "", nil, err
	}
	u, err := url.Parse(c.URL)
	if err != nil {
		return "", nil, problem.Invalid
	}
	reauth := !c.Skip && (slices.Contains(strings.Fields(u.Query().Get("prompt")), "login") || u.Query().Has("max_age"))
	if reauth && !fresh {
		return "", returnOrigins(c), problem.Reauth
	}
	next, err := s.acceptLogin(ctx, key, code, c)
	// The challenge may already be linked to a local session. Entering the
	// password again creates another session, which cannot take over that link.
	if fresh && (err == problem.Reauth || (reauth && err != nil && problem.Classify(err) == problem.Unavailable)) {
		return "", nil, fmt.Errorf("%w: %w", problem.Restart, err)
	}
	if err == problem.Reauth {
		return "", returnOrigins(c), err
	}
	return next, nil, err
}

func (s *Service) acceptLogin(ctx context.Context, key, code string, c hydra.Challenge) (string, error) {
	d, err := s.prepare(ctx, key, c, true)
	if err != nil {
		return "", err
	}
	next, err := s.upstream.AcceptLogin(ctx, code, d.sub, s.ttlSeconds)
	if err != nil {
		return "", err
	}
	if err = s.accounts.Write(ctx, key, func(t *accounts.Change) error {
		return d.recheck(ctx, t, key, c, true)
	}); err != nil {
		return "", err
	}
	return next, nil
}

func (s *Service) Consent(ctx context.Context, key, code, decision string) (Consent, string, error) {
	c, err := s.upstream.Challenge(ctx, "consent", code)
	if err != nil {
		return Consent{}, "", err
	}
	u, err := url.Parse(c.URL)
	if err != nil {
		return Consent{}, "", err
	}
	d, err := s.prepare(ctx, key, c, false)
	if err != nil {
		return Consent{}, "", err
	}
	prompt := strings.Fields(u.Query().Get("prompt"))
	ask := needsConsent(d.client.Trusted, d.grant, c.Scope, prompt)
	if decision == "deny" || (ask && slices.Contains(prompt, "none")) {
		message := "access_denied"
		if decision != "deny" {
			message = "consent_required"
		}
		next, err := s.upstream.RejectConsent(ctx, code, message)
		return Consent{}, next, err
	}
	if ask && decision != "accept" {
		return Consent{d.client, c.Scope, true, returnOrigins(c)}, "", nil
	}

	// Propose a reference without creating a grant. A failed upstream
	// acceptance must not record approval or expand a preexisting grant.
	ref := d.grant.Ref
	if ref == "" {
		ref, err = s.db.NewGrantRef(ctx)
		if err != nil {
			return Consent{}, "", err
		}
	}
	next, err := s.upstream.AcceptConsent(ctx, code, c.Scope, ref)
	if err != nil {
		return Consent{}, "", err
	}
	err = s.accounts.Write(ctx, key, func(t *accounts.Change) error {
		if err := d.recheck(ctx, t, key, c, false); err != nil {
			return err
		}
		g, err := currentGrant(ctx, t, d.client.ID)
		if err != nil {
			return err
		}
		if g.Ref != d.grant.Ref {
			return problem.Reauth
		}
		if decision == "accept" {
			g.Approved = union(g.Approved, c.Scope)
			if slices.Contains(c.Scope, "offline_access") {
				g.OfflineApproved = union(g.OfflineApproved, c.Scope)
			}
		}
		if err = t.Q.SaveGrant(ctx, store.SaveGrantParams{
			Sub: t.Actor, ClientID: d.client.ID, Ref: ref, Scopes: union(g.Scopes, c.Scope),
			Approved: union(nil, g.Approved), OfflineApproved: union(nil, g.OfflineApproved),
		}); err != nil {
			return err
		}
		return t.Audit(t.Actor, "grant."+d.client.ID, c.Scope...)
	})
	if err != nil {
		return Consent{}, "", err
	}
	return Consent{}, next, nil
}

func (s *Service) Revoke(ctx context.Context, key, id string) error {
	err := s.accounts.Write(ctx, key, func(t *accounts.Change) error {
		if err := t.Q.RevokeGrant(ctx, store.RevokeGrantParams{Sub: t.Actor, ClientID: id}); err != nil {
			return err
		}
		return t.Audit(t.Actor, "grant.revoke", id)
	})
	if err == nil {
		s.revocations.Drain(ctx)
	}
	return err
}
