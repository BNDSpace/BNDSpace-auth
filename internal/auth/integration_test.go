package auth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"bndspace-auth/internal/store"
	"github.com/jackc/pgx/v5/pgxpool"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// Each test migrates a fresh schema with the owner and exercises the application
// with the restricted role. No truncation of a shared database is necessary.
func fixture(t *testing.T) (*Service, string, Account) {
	t.Helper()
	if os.Getenv("AUTH_INTEGRATION") != "1" {
		t.Skip("run with make test")
	}
	ctx := t.Context()
	db, err := Database(ctx)
	check(t, err)
	cfg := db.Config()
	db.Close()
	schema := "test_" + digest(random())[:20]
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	db, err = pgxpool.NewWithConfig(ctx, cfg)
	check(t, err)
	ownerCfg := cfg.Copy()
	ownerCfg.ConnConfig.User = "auth_owner"
	pass, err := os.ReadFile("/run/secrets/owner_password")
	check(t, err)
	ownerCfg.ConnConfig.Password = strings.TrimSpace(string(pass))
	owner, err := pgxpool.NewWithConfig(ctx, ownerCfg)
	check(t, err)
	_, err = owner.Exec(ctx, "CREATE SCHEMA "+schema)
	check(t, err)
	t.Cleanup(func() {
		db.Close()
		_, err := owner.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE")
		check(t, err)
		owner.Close()
	})
	check(t, store.Migrate(ctx, owner))
	_, err = owner.Exec(ctx, "GRANT USAGE ON SCHEMA "+schema+" TO auth_runtime; GRANT USAGE ON ALL SEQUENCES IN SCHEMA "+schema+" TO auth_runtime")
	check(t, err)
	s, err := Open(db)
	check(t, err)
	t.Cleanup(func() { s.Redis.Close() })
	check(t, s.Redis.Ping(ctx).Err())
	passphrase := random()
	reg := Registration{Nick: "operator", Name: "测试人员", Email: "owner@example.org", Password: passphrase}
	check(t, s.Bootstrap(ctx, "test", reg))
	if s.Bootstrap(ctx, "test", reg) == nil {
		t.Fatal("duplicate bootstrap")
	}
	raw, err := s.Login(ctx, "Operator", passphrase)
	check(t, err)
	key := digest(raw)
	a, err := session(ctx, db, key)
	check(t, err)
	if a.manager() {
		t.Fatal("agreements required")
	}
	check(t, s.write(ctx, key, func(tx *change) error { return tx.agreements(a.Sub) }))
	a, err = session(ctx, db, key)
	check(t, err)
	if !a.manager() {
		t.Fatal("bootstrap activation failed")
	}
	return s, raw, a
}

func TestOIDC(t *testing.T) {
	s, raw, dev := fixture(t)
	key := digest(raw)
	ctx := t.Context()
	for i := 0; i < 30; i++ {
		r, err := http.Get(s.Hydra.Admin + "/health/ready")
		if err == nil {
			r.Body.Close()
			if r.StatusCode == 200 {
				break
			}
		}
		time.Sleep(time.Second)
	}
	c := store.Client{ID: "test_" + random()[:12], Name: "测试客户端", Public: true, Redirects: []string{"https://app.example.org/cb"}, Scopes: []string{"openid", "profile", "offline_access"}, Enabled: true, Trusted: true}
	_, err := s.Client(ctx, key, c, false)
	check(t, err)
	t.Cleanup(func() { s.Hydra.call(context.Background(), "DELETE", "clients/"+c.ID, nil, nil) })
	jar, _ := cookiejar.New(nil)
	browser := &http.Client{Jar: jar, Timeout: 10 * time.Second, CheckRedirect: transport.CheckRedirect}
	follow := func(raw string) string {
		t.Helper()
		u, err := url.Parse(raw)
		check(t, err)
		req, err := http.NewRequest("GET", s.Hydra.Public+u.RequestURI(), nil)
		check(t, err)
		req.Host = "localhost:8787"
		res, err := browser.Do(req)
		check(t, err)
		defer res.Body.Close()
		loc, err := res.Location()
		if err != nil {
			t.Fatalf("Hydra status %d", res.StatusCode)
		}
		if loc.Query().Get("error") != "" {
			t.Fatalf("authorization: %s", loc.Query().Get("error"))
		}
		return loc.String()
	}
	param := func(raw, key string) string {
		t.Helper()
		u, err := url.Parse(raw)
		check(t, err)
		v := u.Query().Get(key)
		if v == "" {
			t.Fatalf("expected %s on %s", key, u.Path)
		}
		return v
	}
	type tokens struct {
		Access  string `json:"access_token"`
		Refresh string `json:"refresh_token"`
		ID      string `json:"id_token"`
	}
	handler := s.Handler()
	exchange := func(f url.Values, want int) tokens {
		t.Helper()
		f.Set("client_id", c.ID)
		req := httptest.NewRequest("POST", "/oauth2/token", strings.NewReader(f.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != want {
			var e struct{ Error string }
			json.Unmarshal(rec.Body.Bytes(), &e)
			t.Fatalf("exchange %s: status %d (%s)", f.Get("grant_type"), rec.Code, e.Error)
		}
		var out tokens
		check(t, json.Unmarshal(rec.Body.Bytes(), &out))
		return out
	}
	authorize := func() tokens {
		t.Helper()
		verifier := random()
		sum := sha256.Sum256([]byte(verifier))
		q := url.Values{"client_id": {c.ID}, "response_type": {"code"}, "scope": {strings.Join(c.Scopes, " ")}, "redirect_uri": c.Redirects,
			"state": {random()}, "nonce": {random()}, "prompt": {"consent"}, "code_challenge_method": {"S256"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}}
		login := param(follow("/oauth2/auth?"+q.Encode()), "login_challenge")
		next, err := s.SSO(ctx, key, login, false)
		check(t, err)
		code := param(follow(next), "consent_challenge")
		v, _, err := s.Consent(ctx, key, code, "")
		check(t, err)
		if !v.Ask {
			t.Fatal("offline access needs user approval")
		}
		_, next, err = s.Consent(ctx, key, code, "accept")
		check(t, err)
		authCode := param(follow(next), "code")
		return exchange(url.Values{"code": {authCode}, "code_verifier": {verifier}, "grant_type": {"authorization_code"}, "redirect_uri": c.Redirects}, 200)
	}
	first := authorize()
	if first.ID == "" || first.Access == "" || first.Refresh == "" {
		t.Fatal("missing token")
	}
	info, err := s.UserInfo(ctx, first.Access)
	check(t, err)
	if len(info) != 3 || info["sub"] != dev.Sub || info["nickname"] != dev.Nick {
		t.Fatal("unexpected claims")
	}
	var links int
	check(t, s.DB.QueryRow(ctx, "SELECT count(*) FROM login_sessions WHERE session_digest=$1", key).Scan(&links))
	if links == 0 {
		t.Fatal("missing Hydra session association")
	}
	_, err = s.DB.Exec(ctx, "UPDATE accounts SET nickname='renamed' WHERE sub=$1", dev.Sub)
	check(t, err)
	info, err = s.UserInfo(ctx, first.Access)
	check(t, err)
	if info["nickname"] != "renamed" {
		t.Fatal("stale profile")
	}
	rt, err := s.Hydra.inspect(ctx, first.Refresh)
	check(t, err)
	if rt.Use != "refresh_token" {
		t.Fatalf("unexpected token_use %s", rt.Use)
	}
	refresh := func(tok string, status int) tokens {
		return exchange(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok}}, status)
	}
	second := refresh(first.Refresh, 200)
	if second.Refresh == "" || second.Refresh == first.Refresh {
		t.Fatal("rotation failed")
	}
	if _, err = s.Hydra.inspect(ctx, first.Refresh); err == nil {
		t.Fatal("refresh token still active")
	}
	if _, err = s.UserInfo(ctx, second.Refresh); err == nil {
		t.Fatal("userinfo accepted refresh token")
	}
	// A transient upstream failure must not reopen a grant or let the client refresh it.
	offline := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) }))
	adminURL := s.Hydra.Admin
	s.Hydra.Admin = offline.URL
	check(t, s.Revoke(ctx, key, c.ID))
	s.Hydra.Admin = adminURL
	offline.Close()
	var waiting int
	check(t, s.DB.QueryRow(ctx, "SELECT count(*) FROM revocations WHERE kind='consent' AND attempts=1").Scan(&waiting))
	if waiting != 1 {
		t.Fatal("missing retry job")
	}
	if _, err = s.UserInfo(ctx, second.Access); err == nil {
		t.Fatal("revoking grant still readable")
	}
	refresh(second.Refresh, 400)
	_, err = s.DB.Exec(ctx, "UPDATE revocations SET retry_at=now()")
	check(t, err)
	s.Drain(ctx)
	for _, tok := range []string{second.Refresh, second.Access} {
		if _, err = s.Hydra.inspect(ctx, tok); err == nil {
			t.Fatal("upstream token still active after revocation")
		}
	}
	refresh(second.Refresh, 400)
	narrowed := authorize()
	c.Scopes = []string{"openid", "offline_access"}
	_, err = s.Client(ctx, key, c, false)
	check(t, err)
	if _, err = s.UserInfo(ctx, narrowed.Access); err == nil {
		t.Fatal("old profile readable after scope removal")
	}
	refresh(narrowed.Refresh, 400)
	third := authorize()
	info, err = s.UserInfo(ctx, third.Access)
	check(t, err)
	if len(info) != 1 {
		t.Fatal("unexpected fields after reauthorization")
	}
	check(t, s.Logout(ctx, key, false))
	if _, err = s.UserInfo(ctx, third.Access); err != nil {
		t.Fatalf("logout should retain access: %v", err)
	}
	var pending int
	check(t, s.DB.QueryRow(ctx, "SELECT count(*) FROM revocations").Scan(&pending))
	if pending != 0 {
		t.Fatalf("%d pending revocation jobs", pending)
	}
}

func TestHTTP(t *testing.T) {
	s, raw, _ := fixture(t)
	handler := s.Handler()
	for _, path := range []string{"/login", "/register", "/privacy", "/terms", "/recover", "/account", "/admin/accounts", "/admin/invites", "/admin/roster", "/admin/audit", "/admin/clients", "/admin/settings"} {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.AddCookie(&http.Cookie{Name: cookieName, Value: raw})
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, r)
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), "</html>") {
			t.Errorf("%s: %d", path, rec.Code)
		}
	}
	r := httptest.NewRequest(http.MethodPost, "/logout", nil)
	r.AddCookie(&http.Cookie{Name: cookieName, Value: raw})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, r)
	if rec.Code != 403 {
		t.Fatal("missing origin check")
	}
}

func TestRosterForm(t *testing.T) {
	s, raw, _ := fixture(t)
	h := s.Handler()
	sessionCookie := &http.Cookie{Name: cookieName, Value: raw}
	query := httptest.NewRequest("GET", "/admin/roster", nil)
	query.AddCookie(sessionCookie)
	page := httptest.NewRecorder()
	h.ServeHTTP(page, query)
	field := func(page *httptest.ResponseRecorder, name string) string {
		t.Helper()
		match := regexp.MustCompile("name=\"" + name + "\" value=\"([^\"]+)\"").FindStringSubmatch(page.Body.String())
		if len(match) != 2 {
			t.Fatalf("missing %s (%d)", name, page.Code)
		}
		return match[1]
	}
	csrf, cookie := field(page, "csrf"), page.Result().Cookies()[0]
	submit := func(r *http.Request) *httptest.ResponseRecorder {
		r.AddCookie(cookie)
		r.AddCookie(sessionCookie)
		r.Header.Set("Origin", s.Origin)
		out := httptest.NewRecorder()
		h.ServeHTTP(out, r)
		return out
	}
	var b bytes.Buffer
	m := multipart.NewWriter(&b)
	check(t, m.WriteField("csrf", csrf))
	check(t, m.WriteField("confirm", "yes"))
	part, err := m.CreateFormFile("file", "snapshot.csv")
	check(t, err)
	_, err = part.Write([]byte("学号,姓名,年级\n00123456,示例学生,高三"))
	check(t, err)
	check(t, m.Close())
	r := httptest.NewRequest("POST", "/admin/import", &b)
	r.Header.Set("Content-Type", m.FormDataContentType())
	preview := submit(r)
	if preview.Code != 200 || !strings.Contains(preview.Body.String(), "示例学生") {
		t.Fatalf("expected a rendered preview, got %d", preview.Code)
	}
	id := field(preview, "preview")
	form := url.Values{"csrf": {csrf}, "confirm": {"yes"}, "preview": {id}, "action": {"commit"}}
	commit := func() int {
		r := httptest.NewRequest("POST", "/admin/import", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return submit(r).Code
	}
	if status := commit(); status != 303 {
		t.Fatal(status)
	}
	if status := commit(); status != 400 {
		t.Fatal("reused preview")
	}
	rows, err := roster(t.Context(), s.DB, "")
	check(t, err)
	if len(rows) != 1 || rows[0].StudentID != "00123456" || rows[0].ImportID == 0 {
		t.Fatal("missing imported row")
	}
}

func TestDeliveryAndExpiry(t *testing.T) {
	s, raw, _ := fixture(t)
	ctx := t.Context()
	check(t, s.Send("fixture@example.org", "本地测试邮件"))
	var token string
	s.Send = func(to, body string) error { _, token, _ = strings.Cut(body, "?token="); return nil }
	in := Invite{Identity: "staff", Name: "职员", Role: "user", Email: "invite@example.org", Reason: "测试"}
	check(t, s.Invite(ctx, digest(raw), "", in))
	_, err := s.DB.Exec(ctx, "UPDATE invitations SET expires_at=now()-interval '1 second'")
	check(t, err)
	if _, err = s.Register(ctx, Registration{Invitation: token, Nick: "expired", Accepted: true, Password: random()}); err != expired {
		t.Fatal(err)
	}
	var accounts int
	check(t, s.DB.QueryRow(ctx, "SELECT count(*) FROM accounts").Scan(&accounts))
	if accounts != 1 {
		t.Fatal("expired invite created account")
	}
}
