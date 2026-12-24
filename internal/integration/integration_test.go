package integration

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"bndspace-auth/internal/accounts"
	"bndspace-auth/internal/admin"
	"bndspace-auth/internal/app"
	"bndspace-auth/internal/auth"
	"bndspace-auth/internal/i18n"
	"bndspace-auth/internal/oauth"
	"bndspace-auth/internal/problem"
	"bndspace-auth/internal/roster"
	"bndspace-auth/internal/store"
	"bndspace-auth/internal/testsheet"
	"bndspace-auth/internal/web"

	"github.com/jackc/pgx/v5/pgxpool"
)

const sessionCookieName = "__Host-bnds"

type testApp struct {
	*app.App
	DB       *pgxpool.Pool
	owner    *pgxpool.Pool
	config   *app.Config
	Send     func(to, body string) error
	password string
}

func (s *testApp) mac(v string) string {
	h := hmac.New(sha256.New, []byte(s.config.Secret))
	h.Write([]byte(v))
	return hex.EncodeToString(h.Sum(nil))
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// Each test migrates a fresh schema with the owner and exercises the application
// with the restricted role. No truncation of a shared database is necessary.
func fixture(t *testing.T) (*testApp, string, accounts.Account) {
	t.Helper()
	if os.Getenv("AUTH_INTEGRATION") != "1" {
		t.Skip("run with make test")
	}
	ctx := t.Context()
	db, err := app.Database(ctx)
	check(t, err)
	cfg := db.Config()
	db.Close()
	schema := "test_" + accounts.Digest(accounts.Random())[:20]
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
	settings, err := app.Load()
	check(t, err)
	s := &testApp{DB: db, owner: owner, config: settings, Send: settings.Send}
	settings.Send = func(to, body string) error { return s.Send(to, body) }
	// Redis keys derive from the secret, so each test gets its own counters.
	settings.Secret = accounts.Random()
	s.App = app.New(db, settings)
	t.Cleanup(func() { s.config.Redis.Close() })
	check(t, s.config.Redis.Ping(ctx).Err())
	passphrase := accounts.Random()
	s.password = passphrase
	reg := auth.Registration{Nickname: "operator", RealName: "测试人员", Email: "owner@example.org", Password: passphrase}
	check(t, auth.Bootstrap(ctx, s.Accounts, "test", reg))
	if auth.Bootstrap(ctx, s.Accounts, "test", reg) == nil {
		t.Fatal("duplicate bootstrap")
	}
	raw, err := s.Auth.Login(ctx, "Operator", passphrase)
	check(t, err)
	key := accounts.Digest(raw)
	a, err := s.Accounts.Session(ctx, key)
	check(t, err)
	if a.Manager() {
		t.Fatal("agreements required")
	}
	check(t, s.Accounts.AcceptAgreements(ctx, key))
	a, err = s.Accounts.Session(ctx, key)
	check(t, err)
	if !a.Manager() {
		t.Fatal("bootstrap activation failed")
	}
	return s, raw, a
}

func waitForHydra(t *testing.T, s *testApp) {
	t.Helper()
	for range 30 {
		r, err := http.Get(s.config.Hydra.Admin + "/health/ready")
		if err == nil {
			r.Body.Close()
			if r.StatusCode == 200 {
				return
			}
		}
		time.Sleep(time.Second)
	}
	t.Fatal("Hydra did not become ready")
}

func TestOIDC(t *testing.T) {
	s, raw, owner := fixture(t)
	waitForHydra(t, s)
	ctx := t.Context()
	student := roster.Entry{StudentID: "00123456", RealName: "小北", Label: "初二", RosterStatus: "current"}
	check(t, s.Roster.Edit(ctx, accounts.Digest(raw), student, 0))
	dev, session := inviteSession(t, s, "", "student", "dev")
	key := accounts.Digest(session)
	c := oauth.ClientConfig{ID: "test_" + accounts.Random()[:12], Name: "测试客户端", Public: true, Redirects: []string{"https://app.example.org/cb"}, Scopes: []string{"openid", "profile", "real_name", "offline_access"}, Enabled: true, Trusted: true}
	_, err := s.OAuth.SaveClient(ctx, key, c, false)
	check(t, err)
	t.Cleanup(func() { s.config.Hydra.DeleteClient(context.Background(), c.ID) })
	jar, _ := cookiejar.New(nil)
	browser := &http.Client{Jar: jar, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	follow := func(raw string) string {
		t.Helper()
		u, err := url.Parse(raw)
		check(t, err)
		req, err := http.NewRequest("GET", s.config.Hydra.Public+u.RequestURI(), nil)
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
	handler := web.New(s.App)
	// Chromium blocks the final redirect unless the page that held the form
	// allows the application's origin.
	get := func(path, session string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", path, nil)
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: session})
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	assertFormAllowsCallback := func(path, session string) {
		t.Helper()
		rec := get(path, session)
		if policy := rec.Header().Get("Content-Security-Policy"); rec.Code != 200 || !strings.HasSuffix(policy, "form-action 'self' https://app.example.org") {
			t.Fatalf("%s: status %d, policy %q", path, rec.Code, policy)
		}
	}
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
	start := func(scope, prompt string) (login, verifier string) {
		t.Helper()
		verifier = accounts.Random()
		sum := sha256.Sum256([]byte(verifier))
		q := url.Values{"client_id": {c.ID}, "response_type": {"code"}, "scope": {scope}, "redirect_uri": c.Redirects,
			"state": {accounts.Random()}, "nonce": {accounts.Random()}, "prompt": {prompt}, "code_challenge_method": {"S256"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}}
		return param(follow("/oauth2/auth?"+q.Encode()), "login_challenge"), verifier
	}
	authorize := func() tokens {
		t.Helper()
		login, verifier := start(strings.Join(c.Scopes, " "), "consent")
		assertFormAllowsCallback("/login?login_challenge="+url.QueryEscape(login), "")
		next, _, err := s.OAuth.SSO(ctx, key, login, false)
		check(t, err)
		code := param(follow(next), "consent_challenge")
		assertFormAllowsCallback("/consent?consent_challenge="+url.QueryEscape(code), session)
		v, _, err := s.OAuth.Consent(ctx, key, code, "")
		check(t, err)
		if !v.Ask {
			t.Fatal("offline access needs user approval")
		}
		_, next, err = s.OAuth.Consent(ctx, key, code, "accept")
		check(t, err)
		authCode := param(follow(next), "code")
		return exchange(url.Values{"code": {authCode}, "code_verifier": {verifier}, "grant_type": {"authorization_code"}, "redirect_uri": c.Redirects}, 200)
	}

	// An outage must not leave a form whose policy blocks the application once
	// Hydra recovers. Consent is skipped, so no later page can correct it.
	hydraAdmin := s.config.Hydra.Admin
	target, err := url.Parse(hydraAdmin)
	check(t, err)
	proxy := httputil.NewSingleHostReverseProxy(target)
	var reads atomic.Int64
	var down, acceptDown atomic.Bool
	down.Store(true)
	flaky := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" && strings.HasSuffix(r.URL.Path, "/requests/login") {
			reads.Add(1)
			if down.Load() {
				w.WriteHeader(503)
				return
			}
		}
		if r.Method == "PUT" && acceptDown.Load() {
			w.WriteHeader(503)
			return
		}
		proxy.ServeHTTP(w, r)
	}))
	defer flaky.Close()
	defer func() { s.config.Hydra.Admin = hydraAdmin }()
	s.config.Hydra.Admin = flaky.URL
	login, _ := start("openid", "")
	path := "/login?login_challenge=" + url.QueryEscape(login)
	for _, session := range []string{"", session} {
		failed := get(path, session)
		body := failed.Body.String()
		if failed.Code != 503 || strings.Contains(body, `action="/login"`) || !strings.Contains(body, `href="`+s.Origin+path+`"`) {
			t.Fatalf("outage: status %d, want a retry link and no form", failed.Code)
		}
		// This page keeps form-action 'self', so none of its forms may resume sign-in.
		if strings.Contains(body, `name="next"`) || strings.Contains(body, `value="`+path+`"`) {
			t.Fatal("a form on the outage page resumes sign-in")
		}
	}
	down.Store(false)
	assertFormAllowsCallback(path, "")
	next, _, err := s.OAuth.SSO(ctx, key, login, true)
	check(t, err)
	view, next, err := s.OAuth.Consent(ctx, key, param(follow(next), "consent_challenge"), "")
	check(t, err)
	if back := follow(next); view.Ask || !strings.HasPrefix(back, c.Redirects[0]+"?") {
		t.Fatalf("ask %v, returned to %s", view.Ask, back)
	}
	login, _ = start("openid", "login")
	reads.Store(0)
	assertFormAllowsCallback("/login?login_challenge="+url.QueryEscape(login), session)
	if n := reads.Load(); n != 1 {
		t.Fatalf("reauthentication read the challenge %d times", n)
	}

	// With prompt=login, a failed acceptance ties the challenge to a session that
	// the next password entry replaces. Only a new authorization can finish.
	devJar := browser.Jar
	browser.Jar, _ = cookiejar.New(nil)
	signIn := func(login, session string) *httptest.ResponseRecorder {
		t.Helper()
		form := url.Values{"csrf": {s.Auth.CSRF("csrf-cookie", accounts.Digest(session))}, "proof": {proofFor(t, s)},
			"login": {"Operator"}, "password": {s.password}, "login_challenge": {login}}
		req := httptest.NewRequest("POST", "/login", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", s.Origin)
		req.AddCookie(&http.Cookie{Name: "__Host-csrf", Value: "csrf-cookie"})
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: session})
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	newSession := func(rec *httptest.ResponseRecorder) string {
		t.Helper()
		for _, cookie := range rec.Result().Cookies() {
			if cookie.Name == sessionCookieName {
				return cookie.Value
			}
		}
		t.Fatal("sign-in did not set a session")
		return ""
	}
	assertRestart := func(rec *httptest.ResponseRecorder, login string) {
		t.Helper()
		body := rec.Body.String()
		if rec.Code != 503 || !strings.Contains(body, i18n.Pick("", "").Text("errors.oauth")) || strings.Contains(body, url.QueryEscape(login)) || strings.Contains(body, `action="/login"`) {
			t.Fatalf("status %d, want directions back to the application and no way to reuse the challenge", rec.Code)
		}
	}
	login, _ = start("openid", "login")
	acceptDown.Store(true)
	rejected := signIn(login, raw)
	assertRestart(rejected, login)
	// Sign out on this page must work with the session that was just created.
	if csrf := s.Auth.CSRF("csrf-cookie", accounts.Digest(newSession(rejected))); !strings.Contains(rejected.Body.String(), `name="csrf" value="`+csrf+`"`) {
		t.Fatal("the restart page has a CSRF token for the previous session")
	}
	acceptDown.Store(false)
	assertRestart(signIn(login, ""), login)

	login, _ = start("openid", "login")
	accepted := signIn(login, "")
	if accepted.Code != 303 {
		t.Fatalf("restarted sign-in: status %d", accepted.Code)
	}
	_, next, err = s.OAuth.Consent(ctx, accounts.Digest(newSession(accepted)), param(follow(accepted.Header().Get("Location")), "consent_challenge"), "")
	check(t, err)
	if back := follow(next); !strings.HasPrefix(back, c.Redirects[0]+"?") {
		t.Fatalf("restarted sign-in returned to %s", back)
	}

	// Without prompt=login, the retry reuses the session, so it still finishes.
	browser.Jar, _ = cookiejar.New(nil)
	login, _ = start("openid", "")
	path = "/login?login_challenge=" + url.QueryEscape(login)
	acceptDown.Store(true)
	if failed := get(path, session); failed.Code != 503 || !strings.Contains(failed.Body.String(), `href="`+s.Origin+path+`"`) {
		t.Fatalf("acceptance outage: status %d, want a retry link", failed.Code)
	}
	acceptDown.Store(false)
	if retried := get(path, session); retried.Code != 303 {
		t.Fatalf("retried acceptance: status %d", retried.Code)
	}
	browser.Jar = devJar
	s.config.Hydra.Admin = hydraAdmin

	first := authorize()
	if first.ID == "" || first.Access == "" || first.Refresh == "" {
		t.Fatal("missing token")
	}
	info, err := s.OAuth.UserInfo(ctx, first.Access)
	check(t, err)
	if len(info) != 4 || info["name"] != student.RealName || info["sub"] != dev.Sub || info["nickname"] != dev.Nickname {
		t.Fatal("unexpected claims")
	}
	for _, method := range []string{"GET", "POST"} {
		req := httptest.NewRequest(method, "/userinfo", nil)
		req.Header.Set("Authorization", "Bearer "+first.Access)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s UserInfo: %d", method, rec.Code)
		}
		var fields map[string]any
		check(t, json.Unmarshal(rec.Body.Bytes(), &fields))
		if fields["sub"] != dev.Sub || fields["name"] != student.RealName {
			t.Fatal("unexpected HTTP UserInfo")
		}
	}
	var links int
	check(t, s.DB.QueryRow(ctx, "SELECT count(*) FROM login_sessions WHERE session_digest=$1", key).Scan(&links))
	if links == 0 {
		t.Fatal("missing Hydra session association")
	}
	_, err = s.DB.Exec(ctx, "UPDATE accounts SET nickname='renamed' WHERE sub=$1", dev.Sub)
	check(t, err)
	student.RealName = "新姓名"
	check(t, s.Roster.Edit(ctx, accounts.Digest(raw), student, 1))
	current, err := s.Accounts.Session(ctx, key)
	check(t, err)
	found, err := s.Accounts.List(ctx, owner, student.RealName, "")
	check(t, err)
	if current.RealName != student.RealName || len(found.Items) != 1 || found.Items[0].Sub != dev.Sub {
		t.Fatal("stale profile in session or directory")
	}
	info, err = s.OAuth.UserInfo(ctx, first.Access)
	check(t, err)
	if info["nickname"] != "renamed" || info["name"] != student.RealName {
		t.Fatal("stale profile")
	}
	rt, err := s.config.Hydra.Inspect(ctx, first.Refresh)
	check(t, err)
	if rt.Use != "refresh_token" {
		t.Fatalf("unexpected token_use %s", rt.Use)
	}
	refresh := func(tok string, status int) tokens {
		return exchange(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok}}, status)
	}
	// A pending rename pauses the existing grant without revoking it. Restore
	// the real adapter before checking that local state alone blocks access.
	offline := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) }))
	defer offline.Close()
	adminURL := s.config.Hydra.Admin
	s.config.Hydra.Admin = offline.URL
	c.Name = "Renamed client"
	_, err = s.OAuth.SaveClient(ctx, key, c, false)
	s.config.Hydra.Admin = adminURL
	if err != problem.Key("errors.clientPending") {
		t.Fatalf("expected pending sync, got %v", err)
	}
	if _, err = s.OAuth.UserInfo(ctx, first.Access); err == nil {
		t.Fatal("pending client still had profile access")
	}
	refresh(first.Refresh, 400)
	_, err = s.DB.Exec(ctx, "UPDATE clients SET retry_at=now() WHERE id=$1", c.ID)
	check(t, err)
	s.OAuth.RetryClientSync(ctx)
	_, err = s.OAuth.UserInfo(ctx, first.Access)
	check(t, err)
	// At its limit an application is told to wait. Its tokens stay usable.
	userInfo := func() int {
		req := httptest.NewRequest("GET", "/userinfo", nil)
		req.Header.Set("Authorization", "Bearer "+first.Access)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}
	quota := "auth:quota:" + s.mac("app:"+c.ID)
	check(t, s.config.Redis.Set(ctx, quota, auth.GlobalLimit/2, time.Minute).Err())
	if code := userInfo(); code != 429 {
		t.Fatalf("application over its limit: %d", code)
	}
	refresh(first.Refresh, 429)
	check(t, s.config.Redis.Del(ctx, quota).Err())
	// An outage says nothing about the token, so it must not look revoked.
	s.config.Hydra.Admin = offline.URL
	if code := userInfo(); code != 503 {
		t.Fatalf("UserInfo during an outage: %d", code)
	}
	refresh(first.Refresh, 503)
	s.config.Hydra.Admin = adminURL
	// One user cannot spend the application's share.
	own := "auth:quota:" + s.mac("app:"+c.ID+":"+dev.Sub)
	check(t, s.config.Redis.Set(ctx, own, 120, time.Minute).Err())
	if code := userInfo(); code != 429 {
		t.Fatalf("user over their limit: %d", code)
	}
	check(t, s.config.Redis.Del(ctx, own).Err())
	second := refresh(first.Refresh, 200)
	if second.Refresh == "" || second.Refresh == first.Refresh {
		t.Fatal("rotation failed")
	}
	if _, err = s.config.Hydra.Inspect(ctx, first.Refresh); err == nil {
		t.Fatal("refresh token still active")
	}
	if _, err = s.OAuth.UserInfo(ctx, second.Refresh); err == nil {
		t.Fatal("userinfo accepted refresh token")
	}
	// A transient upstream failure must not reopen a grant or let the client refresh it.
	s.config.Hydra.Admin = offline.URL
	check(t, s.OAuth.Revoke(ctx, key, c.ID))
	s.config.Hydra.Admin = adminURL
	var waiting int
	check(t, s.DB.QueryRow(ctx, "SELECT count(*) FROM revocations WHERE kind='consent' AND attempts=1").Scan(&waiting))
	if waiting != 1 {
		t.Fatal("missing retry job")
	}
	if _, err = s.OAuth.UserInfo(ctx, second.Access); err == nil {
		t.Fatal("revoking grant still readable")
	}
	refresh(second.Refresh, 400)
	_, err = s.DB.Exec(ctx, "UPDATE revocations SET retry_at=now()")
	check(t, err)
	s.Revocations.Drain(ctx)
	for _, tok := range []string{second.Refresh, second.Access} {
		if _, err = s.config.Hydra.Inspect(ctx, tok); err == nil {
			t.Fatal("upstream token still active after revocation")
		}
	}
	refresh(second.Refresh, 400)
	narrowed := authorize()
	c.Scopes = []string{"openid", "offline_access"}
	_, err = s.OAuth.SaveClient(ctx, key, c, false)
	check(t, err)
	if _, err = s.OAuth.UserInfo(ctx, narrowed.Access); err == nil {
		t.Fatal("old profile readable after scope removal")
	}
	refresh(narrowed.Refresh, 400)
	third := authorize()
	info, err = s.OAuth.UserInfo(ctx, third.Access)
	check(t, err)
	if len(info) != 1 {
		t.Fatal("unexpected fields after reauthorization")
	}
	check(t, s.Auth.Logout(ctx, key, false))
	if _, err = s.OAuth.UserInfo(ctx, third.Access); err != nil {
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
	handler := web.New(s.App)
	for _, path := range []string{"/login", "/register", "/privacy", "/terms", "/recover", "/account", "/admin/accounts", "/admin/invites", "/admin/roster", "/admin/audit", "/admin/clients", "/admin/settings"} {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: raw})
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, r)
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), "</html>") {
			t.Errorf("%s: %d", path, rec.Code)
		}
		if strings.Contains(rec.Body.String(), `name="reason"`) {
			t.Errorf("%s still requests an operation reason", path)
		}
	}
	r := httptest.NewRequest(http.MethodPost, "/logout", nil)
	r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: raw})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, r)
	if rec.Code != 403 {
		t.Fatal("missing origin check")
	}
}

func TestRosterForm(t *testing.T) {
	s, raw, dev := fixture(t)
	h := web.New(s.App)
	sessionCookie := &http.Cookie{Name: sessionCookieName, Value: raw}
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
	upload := func(filename string, data []byte) *httptest.ResponseRecorder {
		t.Helper()
		var b bytes.Buffer
		m := multipart.NewWriter(&b)
		check(t, m.WriteField("csrf", csrf))
		check(t, m.WriteField("confirm", "yes"))
		part, err := m.CreateFormFile("file", filename)
		check(t, err)
		_, err = part.Write(data)
		check(t, err)
		check(t, m.Close())
		r := httptest.NewRequest("POST", "/admin/import", &b)
		r.Header.Set("Content-Type", m.FormDataContentType())
		return submit(r)
	}
	if upload("snapshot.csv", []byte("学号,姓名,年级\n00123456,示例学生,高三")).Code != 400 {
		t.Fatal("CSV accepted")
	}
	data := [][]string{{"student_id", "name", "grade_label"}, {"00123456", "示例学生", "高三"}}
	legacy := upload("snapshot.xls", testsheet.XLS(t, data...))
	preview := upload("snapshot.xlsx", testsheet.XLSX(t, data...))
	for _, p := range []*httptest.ResponseRecorder{legacy, preview} {
		if p.Code != 200 || !strings.Contains(p.Body.String(), "示例学生") {
			t.Fatalf("expected a rendered preview, got %d", p.Code)
		}
	}
	before, err := s.Roster.List(t.Context(), dev, roster.Filter{})
	check(t, err)
	if len(before.Items) != 0 {
		t.Fatal("upload changed the roster before confirmation")
	}
	id := field(preview, "preview")
	form := url.Values{"csrf": {csrf}, "confirm": {"yes"}, "preview": {id}, "action": {"commit"}}
	post := func(path string, form url.Values) int {
		r := httptest.NewRequest("POST", path, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return submit(r).Code
	}
	if status := post("/admin/import", form); status != 303 {
		t.Fatal(status)
	}
	if status := post("/admin/import", form); status != 400 {
		t.Fatal("reused preview")
	}
	rows, err := s.Roster.List(t.Context(), dev, roster.Filter{})
	check(t, err)
	if len(rows.Items) != 1 || rows.Items[0].StudentID != "00123456" || rows.Items[0].ImportID == 0 {
		t.Fatal("missing imported row")
	}
	add := url.Values{"csrf": {csrf}, "revision": {"0"}, "student_id": {"00123457"},
		"name": {"示例同学"}, "label": {"高一"}, "status": {"current"}}
	if status := post("/admin/roster", add); status != 400 {
		t.Fatalf("expected confirmation check, got %d", status)
	}
	add.Set("confirm", "yes")
	if status := post("/admin/roster", add); status != 303 {
		t.Fatalf("adding a roster entry without a reason returned %d", status)
	}
}

func TestDeliveryAndExpiry(t *testing.T) {
	s, raw, _ := fixture(t)
	ctx := t.Context()
	check(t, s.Send("fixture@example.org", "本地测试邮件"))
	var token string
	s.Send = func(to, body string) error { _, token, _ = strings.Cut(body, "?token="); return nil }
	in := admin.Invite{Identity: "staff", RealName: "职员", Privilege: "user", Email: "invite@example.org"}
	check(t, s.Admin.Invite(ctx, accounts.Digest(raw), in))
	_, err := s.DB.Exec(ctx, "UPDATE invitations SET expires_at=now()-interval '1 second'")
	check(t, err)
	if _, err = s.Auth.Register(ctx, auth.Registration{Invitation: token, Nickname: "expired", Accepted: true, Password: accounts.Random()}); err != problem.Expired {
		t.Fatal(err)
	}
	var accounts int
	check(t, s.DB.QueryRow(ctx, "SELECT count(*) FROM accounts").Scan(&accounts))
	if accounts != 1 {
		t.Fatal("expired invite created account")
	}
}
