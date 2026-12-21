package auth

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"bndspace-auth/internal/store"
	"github.com/jackc/pgx/v5"
	"github.com/labstack/echo/v4"
)

var scopeNames = map[string]string{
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

func validateClient(c store.Client) error {
	if !clientID.MatchString(c.ID) || !validName(c.Name) || len(c.Redirects) == 0 || !slices.Contains(c.Scopes, "openid") {
		return invalid
	}
	for _, sc := range c.Scopes {
		if scopeNames[sc] == "" {
			return invalid
		}
	}
	for _, uri := range c.Redirects {
		u, err := url.Parse(uri)
		if err != nil || u.Hostname() == "" || u.User != nil || strings.ContainsAny(uri, "#*") ||
			(u.Scheme != "https" && !(u.Scheme == "http" && slices.Contains([]string{"localhost", "127.0.0.1", "::1"}, u.Hostname()))) {
			return invalid
		}
	}
	return nil
}

func (s *Service) Client(ctx context.Context, key string, c store.Client, rotate bool) (string, error) {
	if err := validateClient(c); err != nil {
		return "", err
	}
	var secret string
	err := s.manage(ctx, key, func(t *change) error {
		if t.user.Role != "dev" {
			return denied
		}
		old, err := store.New(t.Tx).GetClient(ctx, c.ID)
		create := errors.Is(err, pgx.ErrNoRows)
		if err != nil && !create {
			return err
		}
		if !create && old.Public != c.Public {
			return problem("errors.clientType")
		}
		method, path := "PUT", "clients/"+c.ID
		if create {
			method = "POST"
			path = "clients"
		}
		authMethod := "client_secret_basic"
		if c.Public {
			authMethod = "none"
		}
		grants := []string{"authorization_code"}
		if slices.Contains(c.Scopes, "offline_access") {
			grants = append(grants, "refresh_token")
		}
		body := map[string]any{"client_id": c.ID, "client_name": c.Name, "grant_types": grants,
			"redirect_uris": c.Redirects, "response_types": []string{"code"}, "scope": strings.Join(c.Scopes, " "),
			"token_endpoint_auth_method": authMethod}
		if !c.Public && (create || rotate) {
			secret = random()
			body["client_secret"] = secret
		}
		if err = t.exec(`INSERT INTO clients(id,name,public,redirects,scopes,trusted,enabled)
   VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT(id) DO UPDATE SET name=$2,redirects=$4,scopes=$5,trusted=$6,enabled=$7`,
			c.ID, c.Name, c.Public, c.Redirects, c.Scopes, c.Trusted, c.Enabled); err != nil {
			return err
		}
		if err = t.exec(`WITH gone AS (DELETE FROM app_grants WHERE client_id=$1 AND (NOT $2 OR NOT(scopes <@ $3::text[])) RETURNING *)
   INSERT INTO revocations(account_id,kind,target) SELECT account_id,'consent',client_id FROM gone ON CONFLICT DO NOTHING`, c.ID, c.Enabled, c.Scopes); err != nil {
			return err
		}
		if err = t.audit(c.ID, "client.save", "", "scopes", "trusted", "enabled", "redirects"); err != nil {
			return err
		}
		if rotate && !c.Public {
			if err = t.audit(c.ID, "client.rotate", ""); err != nil {
				return err
			}
		}
		return s.Hydra.call(ctx, method, path, body, nil)
	})
	if err != nil {
		return "", err
	}
	s.Drain(ctx)
	return secret, nil
}

type Grant struct {
	Scopes, Approved, Offline []string
	Ref                       string
}
type Consent struct {
	Client store.Client
	Scopes []string
	Ask    bool
}

func needsConsent(trusted bool, g Grant, scopes, prompt []string) bool {
	if slices.Contains(prompt, "consent") {
		return true
	}
	if slices.Contains(scopes, "offline_access") && !covers(g.Offline, scopes) {
		return true
	}
	return !trusted && !covers(g.Approved, scopes)
}

func (t *change) allowed(c Challenge, login bool) (store.Client, error) {
	client, err := store.New(t.Tx).GetClient(t.ctx, c.Client.ID)
	if err != nil {
		return client, err
	}
	if !t.user.eligible() || !client.Enabled || !slices.Contains(c.Scope, "openid") || !covers(client.Scopes, c.Scope) ||
		(c.Subject != "" && c.Subject != t.actor) || (!login && c.Subject == "") {
		return client, denied
	}
	var blocked bool
	err = t.row(`SELECT EXISTS(SELECT FROM revocations WHERE account_id=$1 AND
 (kind='login' OR (kind='consent' AND target=$2) OR (kind='session' AND target IN ($3,$4))))`, t.actor, client.ID, c.Session, c.LoginSession).Scan(&blocked)
	if err != nil {
		return client, err
	}
	if blocked {
		return client, problem("errors.revoking")
	}
	return client, nil
}

func (s *Service) SSO(ctx context.Context, key, code string, fresh bool) (string, error) {
	c, err := s.Hydra.challenge(ctx, "login", code)
	if err != nil {
		return "", err
	}
	u, err := url.Parse(c.URL)
	if err != nil {
		return "", invalid
	}
	if !fresh && !c.Skip && (slices.Contains(strings.Fields(u.Query().Get("prompt")), "login") || u.Query().Has("max_age")) {
		return "", reauth
	}
	var next string
	err = s.write(ctx, key, func(t *change) error {
		if _, err := t.allowed(c, true); err != nil {
			return err
		}
		if c.Session != "" {
			if err := t.link(c.Session, key); err != nil {
				return err
			}
		}
		next, err = s.Hydra.decide(ctx, "login", code, true, map[string]any{"subject": t.actor, "remember": true, "remember_for": int(s.TTL.Seconds())})
		return err
	})
	return next, err
}

const reauth problem = "errors.reauth"

func (t *change) link(sid, key string) error {
	tag, err := t.Exec(t.ctx, `INSERT INTO login_sessions(sid,session_digest) VALUES ($1,$2)
 ON CONFLICT(sid) DO UPDATE SET session_digest=$2 WHERE login_sessions.session_digest=$2`, sid, key)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return reauth
	}
	return nil
}

func (s *Service) Consent(ctx context.Context, key, code, decision string) (view Consent, next string, err error) {
	c, err := s.Hydra.challenge(ctx, "consent", code)
	if err != nil {
		return
	}
	u, err := url.Parse(c.URL)
	if err != nil {
		return
	}
	prompt := strings.Fields(u.Query().Get("prompt"))
	err = s.write(ctx, key, func(t *change) error {
		client, err := t.allowed(c, false)
		if err != nil {
			return err
		}
		if c.LoginSession != "" {
			if err = t.link(c.LoginSession, key); err != nil {
				return err
			}
		}
		var g Grant
		err = t.row(`SELECT scopes,approved,offline_approved,ref::text FROM app_grants WHERE account_id=$1 AND client_id=$2`, t.actor, client.ID).Scan(&g.Scopes, &g.Approved, &g.Offline, &g.Ref)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		ask := needsConsent(client.Trusted, g, c.Scope, prompt)
		if decision == "deny" || (ask && slices.Contains(prompt, "none")) {
			message := "access_denied"
			if decision != "deny" {
				message = "consent_required"
			}
			next, err = s.Hydra.decide(ctx, "consent", code, false, map[string]any{"error": message, "status_code": 403})
			return err
		}
		if ask && decision != "accept" {
			view = Consent{client, c.Scope, true}
			return nil
		}
		if decision == "accept" {
			g.Approved = union(g.Approved, c.Scope)
			if slices.Contains(c.Scope, "offline_access") {
				g.Offline = union(g.Offline, c.Scope)
			}
		}
		err = t.row(`INSERT INTO app_grants(account_id,client_id,scopes,approved,offline_approved)
   VALUES($1,$2,$3,$4,$5) ON CONFLICT(account_id,client_id) DO UPDATE SET scopes=$3,approved=$4,offline_approved=$5,updated_at=now()
   RETURNING ref::text`, t.actor, client.ID, union(g.Scopes, c.Scope), union(nil, g.Approved), union(nil, g.Offline)).Scan(&g.Ref)
		if err != nil {
			return err
		}
		if err = t.audit(t.actor, "grant."+client.ID, "", c.Scope...); err != nil {
			return err
		}
		next, err = s.Hydra.decide(ctx, "consent", code, true, map[string]any{"grant_scope": c.Scope, "remember": false,
			"session": map[string]any{"access_token": map[string]string{"grant_ref": g.Ref}}})
		return err
	})
	return
}

func claims(a Account, scopes []string) map[string]any {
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

func (s *Service) authorized(ctx context.Context, v Token) (Account, error) {
	scopes := strings.Fields(v.Scope)
	if !v.Active || !slices.Contains(scopes, "openid") {
		return Account{}, denied
	}
	a, err := account(s.DB.QueryRow(ctx, accountQuery+`JOIN app_grants g ON a.sub=g.account_id JOIN clients c ON c.id=g.client_id
 WHERE a.sub=$1 AND c.id=$2 AND c.enabled AND g.ref::text=$3 AND $4::text[] <@ c.scopes AND $4::text[] <@ g.scopes
 AND NOT EXISTS(SELECT FROM revocations r WHERE r.account_id=a.sub AND kind='consent' AND target=c.id)`, v.Sub, v.Client, v.Ext.Ref, scopes))
	if err != nil {
		return Account{}, err
	}
	if !a.eligible() {
		return Account{}, denied
	}
	return a, nil
}

func (s *Service) UserInfo(ctx context.Context, token string) (map[string]any, error) {
	v, err := s.Hydra.inspect(ctx, token)
	if err != nil {
		return nil, err
	}
	if v.Use != "access_token" {
		return nil, denied
	}
	a, err := s.authorized(ctx, v)
	if err != nil {
		return nil, err
	}
	return claims(a, strings.Fields(v.Scope)), nil
}

// The sole public token route. Hydra authenticates clients, enforces PKCE and
// rotates tokens. Never release a response for a stale code or a revoked grant.
func (s *Service) exchange(c echo.Context) error {
	req := c.Request()
	ctx := req.Context()
	fail := func() error { return c.JSON(400, map[string]string{"error": "invalid_grant"}) }
	if err := req.ParseForm(); err != nil {
		return fail()
	}
	f := req.PostForm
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
		v, err := s.Hydra.inspect(ctx, f.Get("refresh_token"))
		if err != nil || v.Use != "refresh_token" || !slices.Contains(strings.Fields(v.Scope), "offline_access") {
			return fail()
		}
		if _, err = s.authorized(ctx, v); err != nil {
			return fail()
		}
	default:
		return fail()
	}
	r, err := http.NewRequestWithContext(ctx, "POST", s.Hydra.Public+"/oauth2/token", strings.NewReader(f.Encode()))
	if err != nil {
		return err
	}
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Authorization", req.Header.Get("Authorization"))
	res, err := transport.Do(r)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return err
	}
	if res.StatusCode == 200 {
		var out struct {
			Access  string `json:"access_token"`
			Refresh string `json:"refresh_token"`
		}
		if json.Unmarshal(data, &out) != nil || out.Access == "" {
			return fail()
		}
		v, err := s.Hydra.inspect(ctx, out.Access)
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
	return c.Blob(res.StatusCode, "application/json", data)
}
