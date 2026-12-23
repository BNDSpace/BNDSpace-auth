package integration

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"bndspace-auth/internal/accounts"
	"bndspace-auth/internal/admin"
	"bndspace-auth/internal/auth"
	"bndspace-auth/internal/i18n"
	"bndspace-auth/internal/problem"
	"bndspace-auth/internal/roster"
	"bndspace-auth/internal/store"
	"bndspace-auth/internal/testsheet"
	"bndspace-auth/internal/web"

	altcha "github.com/altcha-org/altcha-lib-go"
)

func invite(t *testing.T, s *testApp, key, identity, role string) (accounts.Account, string) {
	t.Helper()
	ctx := t.Context()
	var token string
	s.Send = func(to, body string) error { _, token, _ = strings.Cut(body, "?token="); return nil }
	in := admin.Invite{Email: accounts.Random() + "@example.org", Identity: identity, Privilege: role, RealName: "职员"}
	if key == "" {
		check(t, s.Admin.InviteDev(ctx, "operator", in))
	} else {
		check(t, s.Admin.Invite(ctx, key, in))
	}
	var count int
	check(t, s.DB.QueryRow(ctx, "SELECT count(*) FROM accounts WHERE email=$1", in.Email).Scan(&count))
	if count != 0 {
		t.Fatal("invitation created account prematurely")
	}
	reg := auth.Registration{Invitation: token, Nickname: accounts.Random()[:14], Password: accounts.Random(), Accepted: true, StudentID: "00123456", RealName: "小北"}
	id, err := s.Auth.Register(ctx, reg)
	check(t, err)
	if _, err = s.Auth.Register(ctx, reg); err == nil {
		t.Fatal("invitation reused")
	}
	raw, err := s.Auth.Login(ctx, in.Email, reg.Password)
	check(t, err)
	a, err := s.Accounts.Session(ctx, accounts.Digest(raw))
	check(t, err)
	if a.Sub != id || a.Identity != identity || a.Privilege != role {
		t.Fatal("incorrect activation")
	}
	return a, accounts.Digest(raw)
}

func TestRosterAndRoles(t *testing.T) {
	s, raw, owner := fixture(t)
	ctx := t.Context()
	key := accounts.Digest(raw)
	_, adminKey := invite(t, s, key, "staff", "admin")
	student := roster.Entry{StudentID: "00123456", RealName: "小北", Label: "初二", RosterStatus: "current"}
	check(t, s.Roster.Edit(ctx, adminKey, student, 0))
	snapshot := testsheet.XLSX(t, []string{"学号", "姓名", "年级"}, []string{"00123456", "小北", "初二"}, []string{"00123457", "同学乙", "高一"})
	p, err := s.Roster.Preview(ctx, adminKey, snapshot, ".xlsx")
	check(t, err)
	dev, dk := invite(t, s, "", "student", "dev")
	if !dev.Manager() {
		t.Fatal("student dev should have access")
	}
	if err = s.Roster.Import(ctx, adminKey, p.ID, nil); !errors.Is(err, problem.Stale) {
		t.Fatalf("expected stale preview, got %v", err)
	}
	p, err = s.Roster.Preview(ctx, adminKey, snapshot, ".xlsx")
	check(t, err)
	check(t, s.Roster.Import(ctx, adminKey, p.ID, nil))
	for _, action := range []string{"reset", "unbind", "ban", "delete", "role"} {
		if _, err = s.Admin.Apply(ctx, adminKey, admin.Action{Target: dev.Sub, Action: action, Privilege: "user"}); !errors.Is(err, problem.Denied) {
			t.Fatalf("admin action %s: %v", action, err)
		}
	}
	if _, err = s.Admin.Apply(ctx, key, admin.Action{Target: dev.Sub, Action: "role", Privilege: "admin"}); !errors.Is(err, problem.Denied) {
		t.Fatal("student admin not rejected")
	}
	student.Label = "初三"
	check(t, s.Roster.Edit(ctx, adminKey, student, 2))
	check(t, s.Roster.Edit(ctx, adminKey, roster.Entry{StudentID: "00123458", RealName: "同学丙", Label: "高一", RosterStatus: "current"}, 0))
	upload := testsheet.XLSX(t, []string{"学号", "姓名", "年级"}, []string{"00123459", "同学丁", "高一"})
	p, err = s.Roster.Preview(ctx, adminKey, upload, ".xlsx")
	check(t, err)
	if p.Stats["diff.conflict"] != 2 || p.Stats["diff.dev"] != 1 {
		t.Fatal(p.Stats)
	}
	choices := map[string]string{}
	for _, d := range p.Changes {
		if d.Conflict {
			choices[d.Old.ID] = "take"
			if d.Old.StudentID == "00123458" {
				choices[d.Old.ID] = "keep"
			}
		}
	}
	if err = s.Roster.Import(ctx, adminKey, p.ID, map[string]string{}); err == nil {
		t.Fatal("missing decision accepted")
	}
	check(t, s.Roster.Import(ctx, adminKey, p.ID, choices))
	rows, err := s.Roster.List(ctx, owner, roster.Filter{})
	check(t, err)
	if len(rows.Items) != 4 || rows.Items[1].RosterStatus != "alumni" || rows.Items[1].RealName != "同学乙" || rows.Items[1].Grade != 10 || !rows.Items[2].Manual || rows.Items[2].RosterStatus != "current" {
		t.Fatal("lost roster data")
	}
	a, err := s.Accounts.Session(ctx, dk)
	check(t, err)
	if !a.Manager() || a.RosterStatus != "alumni" || a.Grade != 9 {
		t.Fatal("alumni dev sync")
	}
	check(t, admin.OperatorPrivilege(ctx, s.Accounts, "ops", owner.Sub, false))
	if _, err = s.Admin.Apply(ctx, key, admin.Action{Target: a.Sub, Action: "unbind"}); !errors.Is(err, problem.Denied) {
		t.Fatal("demoted operator still authorized")
	}
	if err = admin.OperatorPrivilege(ctx, s.Accounts, "ops", a.Sub, false); !errors.Is(err, problem.LastDev) {
		t.Fatalf("last dev guard: %v", err)
	}
	check(t, admin.OperatorPrivilege(ctx, s.Accounts, "ops", owner.Sub, true))
	_, err = s.Admin.Apply(ctx, key, admin.Action{Target: a.Sub, Action: "unbind"})
	check(t, err)
	a, err = s.Accounts.Session(ctx, dk)
	check(t, err)
	if a.Manager() || a.StudentID != "" || a.RealName != "" || a.Privilege != "dev" {
		t.Fatal("bad unbind")
	}
	check(t, s.Roster.Rebind(ctx, dk, "00123459", "同学丁"))
	a, err = s.Accounts.Session(ctx, dk)
	check(t, err)
	if !a.Manager() {
		t.Fatal("dev did not resume")
	}
	// Only one of two concurrent transitions may leave the last eligible dev.
	result := make(chan error, 2)
	go func() { result <- admin.OperatorPrivilege(ctx, s.Accounts, "ops", owner.Sub, false) }()
	go func() { result <- admin.OperatorPrivilege(ctx, s.Accounts, "ops", a.Sub, false) }()
	e1, e2 := <-result, <-result
	if !(e1 == nil && errors.Is(e2, problem.LastDev) || e2 == nil && errors.Is(e1, problem.LastDev)) {
		t.Fatalf("concurrent role change %v %v", e1, e2)
	}
	n, err := store.New(s.DB).UsableDevs(ctx)
	check(t, err)
	if n != 1 {
		t.Fatal(n)
	}
}

func TestAccountLifecycle(t *testing.T) {
	s, raw, _ := fixture(t)
	ctx := t.Context()
	key := accounts.Digest(raw)
	student := roster.Entry{StudentID: "00000009", RealName: "示例学生", Label: "直升七年级", RosterStatus: "current"}
	check(t, s.Roster.Edit(ctx, key, student, 0))
	var code string
	s.Send = func(to, body string) error { code = regexp.MustCompile("[0-9]{6}").FindString(body); return nil }
	reg := auth.Registration{Nickname: "example_student", Email: accounts.Random() + "@example.org", Password: accounts.Random(), StudentID: student.StudentID, RealName: student.RealName, Accepted: true}
	register := func() string {
		t.Helper()
		check(t, s.Auth.SendCode(ctx, "", auth.CodeRequest{Purpose: "register", Email: reg.Email, Accepted: true, StudentID: reg.StudentID, RealName: reg.RealName}))
		reg.Code = code
		id, err := s.Auth.Register(ctx, reg)
		check(t, err)
		if _, err = s.Auth.Register(ctx, reg); err == nil {
			t.Fatal("reused code")
		}
		return id
	}
	id := register()
	get := func(p string) string {
		t.Helper()
		r, err := s.Auth.Login(ctx, reg.Nickname, p)
		check(t, err)
		return accounts.Digest(r)
	}
	first, second := get(reg.Password), get(reg.Password)
	newPass := accounts.Random()
	check(t, s.Auth.Update(ctx, first, "password", reg.Password, newPass, ""))
	if _, err := s.Accounts.Session(ctx, second); err == nil {
		t.Fatal("old device still active")
	}
	link, err := s.Admin.Apply(ctx, key, admin.Action{Target: id, Action: "reset"})
	check(t, err)
	_, err = s.Accounts.Session(ctx, first)
	check(t, err)
	check(t, s.Auth.Reset(ctx, link, "", "", reg.Password))
	if _, err = s.Accounts.Session(ctx, first); err == nil {
		t.Fatal("reset did not log out")
	}
	if err = s.Auth.Reset(ctx, link, "", "", newPass); err == nil {
		t.Fatal("reused link")
	}
	_, err = s.Admin.Apply(ctx, key, admin.Action{Target: id, Action: "ban"})
	check(t, err)
	student.RealName = "新姓名"
	check(t, s.Roster.Edit(ctx, key, student, 1))
	if _, err = s.Auth.Login(ctx, reg.Nickname, reg.Password); err == nil {
		t.Fatal("roster unbanned user")
	}
	_, err = s.Admin.Apply(ctx, key, admin.Action{Target: id, Action: "delete"})
	check(t, err)
	reg.RealName = student.RealName
	// Move only this fixture's cooldown forward to simulate registration after 60 seconds.
	check(t, s.config.Redis.Del(ctx, "auth:quota:"+s.mac("resend:"+strings.ToLower(reg.Email))).Err())
	if register() == id {
		t.Fatal("reused sub")
	}
	var audit string
	check(t, s.DB.QueryRow(ctx, "SELECT string_agg(row_to_json(a)::text,',') FROM audit_log a").Scan(&audit))
	for _, pii := range []string{student.RealName, reg.Nickname, reg.Email, reg.Password, student.StudentID, link} {
		if strings.Contains(audit, pii) {
			t.Fatal("personal value in audit")
		}
	}
	if _, err = s.DB.Exec(ctx, "UPDATE audit_log SET action='edited'"); err == nil {
		t.Fatal("audit writable")
	}
}

func proofFor(t *testing.T, s *testApp) string {
	t.Helper()
	p, err := s.Auth.Challenge()
	check(t, err)
	sol, err := altcha.SolveChallenge(p.Challenge, p.Salt, altcha.SHA256, int(p.MaxNumber), 0, nil)
	check(t, err)
	raw, err := json.Marshal(altcha.Payload{Algorithm: p.Algorithm, Salt: p.Salt, Signature: p.Signature, Challenge: p.Challenge, Number: int64(sol.Number)})
	check(t, err)
	return string(raw)
}

func TestVerification(t *testing.T) {
	s, raw, a := fixture(t)
	ctx := t.Context()
	proof := proofFor(t, s)
	check(t, s.Auth.Proof(ctx, proof))
	if s.Auth.Proof(ctx, proof) == nil {
		t.Fatal("challenge replay")
	}
	var code string
	s.Send = func(to, body string) error { code = regexp.MustCompile("[0-9]{6}").FindString(body); return nil }
	email := accounts.Random() + "@example.org"
	student := roster.Entry{StudentID: "00123457", RealName: "小北", Label: "初二", RosterStatus: "current"}
	check(t, s.Roster.Edit(ctx, accounts.Digest(raw), student, 0))
	req := auth.CodeRequest{Purpose: "register", Email: email, Accepted: true, StudentID: student.StudentID, RealName: student.RealName}
	check(t, s.Auth.SendCode(ctx, "", req))
	if s.Auth.SendCode(ctx, "", req) == nil {
		t.Fatal("cooldown missing")
	}
	try := func(code string) error {
		_, err := s.Auth.Register(ctx, auth.Registration{Accepted: true, Email: email, Nickname: "verify", Code: code, Password: accounts.Random()})
		return err
	}
	for range 5 {
		if !errors.Is(try("incorrect"), problem.Expired) {
			t.Fatal("wrong code")
		}
	}
	if !errors.Is(try(code), problem.Expired) {
		t.Fatal("attempt limit ignored")
	}
	for i := 0; i < 10; i++ {
		who := a.Nickname
		if i%2 == 0 {
			who = a.Email
		}
		if _, err := s.Auth.Login(ctx, who, "wrong"); !errors.Is(err, problem.BadLogin) {
			t.Fatal(err)
		}
	}
	if s.config.Redis.Exists(ctx, "auth:lock:"+a.Sub).Val() != 1 {
		t.Fatal("account lock missing")
	}
}

func TestWebSignup(t *testing.T) {
	s, raw, _ := fixture(t)
	ctx := t.Context()
	check(t, s.Roster.Edit(ctx, accounts.Digest(raw), roster.Entry{StudentID: "00000010", RealName: "小北", Label: "高一", RosterStatus: "current"}, 0))
	h := web.New(s.App)
	req := httptest.NewRequest("GET", "/register", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	csrf := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(rec.Body.String())[1]
	cookie := rec.Result().Cookies()[0]
	post := func(path string, f url.Values) *httptest.ResponseRecorder {
		t.Helper()
		f.Set("csrf", csrf)
		f.Set("proof", proofFor(t, s))
		r := httptest.NewRequest("POST", path, strings.NewReader(f.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", s.Origin)
		r.AddCookie(cookie)
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, r)
		return rr
	}
	var code string
	s.Send = func(to, body string) error { code = regexp.MustCompile("[0-9]{6}").FindString(body); return nil }
	email := accounts.Random() + "@example.org"
	if r := post("/code", url.Values{"email": {email}, "purpose": {"register"}, "age": {"yes"}, "privacy": {accounts.PrivacyVersion}, "terms": {accounts.TermsVersion}, "student_id": {"00000010"}, "name": {"小北"}}); r.Code != 200 {
		t.Fatal(r.Code)
	}
	pass := accounts.Random()
	form := url.Values{"age": {"yes"}, "terms": {accounts.TermsVersion}, "privacy": {accounts.PrivacyVersion}, "student_id": {"00000010"}, "name": {"小北"}, "nickname": {"testUser"}, "password": {pass}, "email": {email}, "code": {code}}
	form.Set("login_challenge", "app+request")
	if r := post("/register", form); r.Code != 303 || r.Header().Get("Location") != "/login?login_challenge=app%2Brequest" {
		t.Fatalf("register %d %s", r.Code, r.Header().Get("Location"))
	}
	for _, path := range []string{"/login", "/register", "/recover"} {
		r := httptest.NewRequest("GET", path+"?login_challenge=a%2Bb%26c", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		page := rec.Body.String()
		links := regexp.MustCompile(`class="card-links">[\s\S]*?</(?:div|p)>\s`).FindString(page)
		if !strings.Contains(page, `name="login_challenge" value="a&#43;b&amp;c"`) || !strings.Contains(links, "?login_challenge=a%2bb%26c") {
			t.Fatalf("%s lost the application's sign-in request", path)
		}
	}
	retry := post("/login", url.Values{"login": {"testUser"}, "password": {"not-the-password"}, "login_challenge": {"app-request"}})
	body := retry.Body.String()
	if retry.Code != 400 || !strings.Contains(body, `role="alert"`) || !strings.Contains(body, `value="testUser"`) ||
		!strings.Contains(body, `name="login_challenge" value="app-request"`) || strings.Contains(body, "not-the-password") {
		t.Fatal("login retry should preserve only the identifier and SSO challenge")
	}
	recovery := make(chan string, 1)
	s.Send = func(to, body string) error { recovery <- regexp.MustCompile("[0-9]{6}").FindString(body); return nil }
	check(t, s.config.Redis.Del(ctx, "auth:quota:"+s.mac("resend:"+strings.ToLower(email))).Err())
	if r := post("/code", url.Values{"email": {email}, "purpose": {"recover"}}); r.Code != 200 {
		t.Fatalf("recovery code %d", r.Code)
	}
	select {
	case code = <-recovery:
	case <-time.After(10 * time.Second):
		t.Fatal("recovery mail was not sent")
	}
	pass = accounts.Random()
	if r := post("/recover", url.Values{"email": {email}, "code": {code}, "password": {pass}, "login_challenge": {"app+request"}}); r.Header().Get("Location") != "/login?login_challenge=app%2Brequest" {
		t.Fatalf("recovery lost the sign-in request: %d %s", r.Code, r.Header().Get("Location"))
	}
	waitForHydra(t, s)
	if r := post("/login", url.Values{"login": {email}, "password": {pass}, "login_challenge": {"unknown"}}); r.Code != 400 || !strings.Contains(r.Body.String(), i18n.Default.Text("errors.signinExpired")) {
		t.Fatalf("expired sign-in request: %d", r.Code)
	}
	r := post("/login", url.Values{"login": {email}, "password": {pass}})
	if r.Code != 303 || r.Result().Cookies()[0].Name != sessionCookieName {
		t.Fatalf("login %d", r.Code)
	}
}

func TestContactAndRecovery(t *testing.T) {
	s, raw, a := fixture(t)
	ctx, key := t.Context(), accounts.Digest(raw)
	var code string
	s.Send = func(to, body string) error { code = regexp.MustCompile("[0-9]{6}").FindString(body); return nil }
	email := accounts.Random() + "@example.org"
	pass := s.password
	var err error
	check(t, s.Auth.SendCode(ctx, key, auth.CodeRequest{Purpose: "email", Email: email}))
	check(t, s.Auth.Update(ctx, key, "email", pass, email, code))
	check(t, s.Auth.Update(ctx, key, "nickname", pass, "changed", ""))
	a, err = s.Accounts.Session(ctx, key)
	check(t, err)
	if a.Nickname != "changed" || !a.Verified || a.Email != email {
		t.Fatal("profile did not update")
	}
	send := func() string {
		t.Helper()
		check(t, s.config.Redis.Del(ctx, "auth:quota:"+s.mac("resend:"+strings.ToLower(email))).Err())
		check(t, s.Auth.SendCode(ctx, "", auth.CodeRequest{Purpose: "recover", Email: email}))
		return code
	}
	staleCode := send()
	check(t, s.Auth.Update(ctx, key, "password", pass, accounts.Random(), ""))
	if err = s.Auth.Reset(ctx, "", email, staleCode, pass); err != problem.Expired {
		t.Fatal("recovery code survived password change")
	}
	recovered := accounts.Random()
	check(t, s.Auth.Reset(ctx, "", email, send(), recovered))
	if _, err = s.Accounts.Session(ctx, key); err == nil {
		t.Fatal("recovery kept a session")
	}
	for range 11 {
		raw, err = s.Auth.Login(ctx, email, recovered)
		check(t, err)
	}
	var n int
	check(t, s.DB.QueryRow(ctx, "SELECT count(*) FROM sessions WHERE account_id=$1", a.Sub).Scan(&n))
	if n != 10 {
		t.Fatalf("got %d simultaneous sessions", n)
	}
	check(t, s.Auth.Logout(ctx, accounts.Digest(raw), true))
	check(t, s.DB.QueryRow(ctx, "SELECT count(*) FROM sessions WHERE account_id=$1", a.Sub).Scan(&n))
	if n != 0 {
		t.Fatal("logout did not end all sessions")
	}
}

func TestStaffProfileLifecycle(t *testing.T) {
	s, raw, dev := fixture(t)
	ctx, key := t.Context(), accounts.Digest(raw)
	staff, _ := invite(t, s, key, "staff", "user")
	if dev.RealName != "测试人员" || staff.RealName != "职员" {
		t.Fatal("staff name missing")
	}
	var count int
	check(t, s.DB.QueryRow(ctx, "SELECT count(*) FROM invitations WHERE real_name IS NOT NULL").Scan(&count))
	if count != 0 {
		t.Fatal("invitation retained name")
	}
	_, err := s.Admin.Apply(ctx, key, admin.Action{Target: staff.Sub, Action: "delete"})
	check(t, err)
	check(t, s.DB.QueryRow(ctx, "SELECT count(*) FROM staff_profiles WHERE account_id=$1", staff.Sub).Scan(&count))
	if count != 0 {
		t.Fatal("staff profile survived deletion")
	}
}

func TestStudentProfileBinding(t *testing.T) {
	s, raw, dev := fixture(t)
	ctx, key := t.Context(), accounts.Digest(raw)
	e := roster.Entry{StudentID: "00001234", RealName: "同学", Label: "初一", RosterStatus: "current"}
	check(t, s.Roster.Edit(ctx, key, e, 0))
	for _, stmt := range []string{"DELETE FROM student_profiles", "UPDATE student_profiles SET student_id='00000001'"} {
		if _, err := s.DB.Exec(ctx, stmt); err == nil {
			t.Fatal("runtime can remove or renumber a student")
		}
	}
	requests := make([]auth.Registration, 2)
	for i := range requests {
		var token string
		s.Send = func(to, body string) error { _, token, _ = strings.Cut(body, "?token="); return nil }
		check(t, s.Admin.InviteDev(ctx, "ops", admin.Invite{Identity: "student", Email: accounts.Random() + "@example.org"}))
		requests[i] = auth.Registration{Invitation: token, Nickname: accounts.Random()[:12], Password: accounts.Random(), Accepted: true, StudentID: e.StudentID, RealName: e.RealName}
	}
	result := make(chan error, 2)
	for _, in := range requests {
		go func() { _, err := s.Auth.Register(ctx, in); result <- err }()
	}
	a, b := <-result, <-result
	if !((a == nil && errors.Is(b, problem.MatchFailed)) || (b == nil && errors.Is(a, problem.MatchFailed))) {
		t.Fatalf("expected exactly one binding: %v, %v", a, b)
	}
	rows, err := s.Roster.List(ctx, dev, roster.Filter{})
	check(t, err)
	if len(rows.Items) != 1 || rows.Items[0].Sub == "" {
		t.Fatal("missing binding")
	}
	var count int
	check(t, s.DB.QueryRow(ctx, "SELECT count(*) FROM accounts WHERE identity='student'").Scan(&count))
	if count != 1 {
		t.Fatal("failed binding left a student account")
	}
	_, err = s.Admin.Apply(ctx, key, admin.Action{Target: rows.Items[0].Sub, Action: "delete"})
	check(t, err)
	rows, err = s.Roster.List(ctx, dev, roster.Filter{})
	check(t, err)
	if len(rows.Items) != 1 || rows.Items[0].Sub != "" || rows.Items[0].RealName != e.RealName || rows.Items[0].Grade != 7 {
		t.Fatal("profile lost on account deletion")
	}
}

func TestAccountRoutes(t *testing.T) {
	s, raw, dev := fixture(t)
	ctx := t.Context()
	h := web.New(s.App)
	send := func(path, session string, form url.Values) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest("GET", path, nil)
		if form != nil {
			form.Set("csrf", s.Auth.CSRF("csrf-cookie", accounts.Digest(session)))
			r = httptest.NewRequest("POST", path, strings.NewReader(form.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.Header.Set("Origin", s.Origin)
			r.AddCookie(&http.Cookie{Name: "__Host-csrf", Value: "csrf-cookie"})
		}
		if session != "" {
			r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: session})
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec
	}
	redirect := func(r *httptest.ResponseRecorder, location string) {
		t.Helper()
		if r.Code != 303 || r.Header().Get("Location") != location {
			t.Fatalf("got %d %q, want redirect to %q", r.Code, r.Header().Get("Location"), location)
		}
	}
	for _, path := range []string{"/account", "/consent"} {
		redirect(send(path, "", nil), "/login")
	}
	_, err := s.owner.Exec(ctx, "DELETE FROM agreements WHERE account_id=$1", dev.Sub)
	check(t, err)
	for _, path := range []string{"/account", "/consent"} {
		r := send(path+"?login_challenge=abc", raw, nil)
		if r.Code != 200 || !strings.Contains(r.Body.String(), `action="/agreements"`) || !strings.Contains(r.Body.String(), `value="abc"`) {
			t.Fatalf("%s missing agreement or challenge", path)
		}
	}
	if r := send("/agreements", raw, url.Values{}); r.Code != 400 {
		t.Fatalf("missing agreement: %d", r.Code)
	}
	redirect(send("/agreements", raw, url.Values{"age": {"yes"}, "privacy": {accounts.PrivacyVersion}, "terms": {accounts.TermsVersion}, "login_challenge": {"a+b"}}), "/account?login_challenge=a%2Bb")
	redirect(send("/account?login_challenge=a%2Bb", raw, nil), "/login?login_challenge=a%2Bb")
	redirect(send("/update", raw, url.Values{"kind": {"nickname"}, "old": {s.password}, "value": {"updated"}}), "/account")
	other, err := s.Auth.Login(ctx, "updated", s.password)
	check(t, err)
	redirect(send("/logout", raw, url.Values{}), "/login")
	redirect(send("/account", raw, nil), "/login")
	if r := send("/account", other, nil); r.Code != 200 {
		t.Fatal("other session ended")
	}
	third, err := s.Auth.Login(ctx, "updated", s.password)
	check(t, err)
	redirect(send("/logout", other, url.Values{"all": {"yes"}}), "/login")
	redirect(send("/account", third, nil), "/login")
}
