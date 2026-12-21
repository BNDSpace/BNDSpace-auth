package auth

import (
	"encoding/json"
	"errors"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"bndspace-auth/internal/store"
	altcha "github.com/altcha-org/altcha-lib-go"
)

func invite(t *testing.T, s *Service, key, identity, role string) (Account, string) {
	t.Helper()
	ctx := t.Context()
	var token string
	s.Send = func(to, body string) error { _, token, _ = strings.Cut(body, "?token="); return nil }
	in := Invite{Email: random() + "@example.org", Identity: identity, Role: role, Name: "职员", Reason: "测试"}
	op := ""
	if key == "" {
		op = "operator"
	}
	check(t, s.Invite(ctx, key, op, in))
	var count int
	check(t, s.DB.QueryRow(ctx, "SELECT count(*) FROM accounts WHERE email=$1", in.Email).Scan(&count))
	if count != 0 {
		t.Fatal("invitation created account prematurely")
	}
	reg := Registration{Invitation: token, Nick: random()[:14], Password: random(), Accepted: true, StudentID: "00123456", Name: "小北"}
	id, err := s.Register(ctx, reg)
	check(t, err)
	if _, err = s.Register(ctx, reg); err == nil {
		t.Fatal("invitation reused")
	}
	raw, err := s.Login(ctx, in.Email, reg.Password)
	check(t, err)
	a, err := session(ctx, s.DB, digest(raw))
	check(t, err)
	if a.Sub != id || a.Identity != identity || a.Role != role {
		t.Fatal("incorrect activation")
	}
	return a, digest(raw)
}

func TestRosterAndRoles(t *testing.T) {
	s, raw, owner := fixture(t)
	ctx := t.Context()
	key := digest(raw)
	_, admin := invite(t, s, key, "staff", "admin")
	student := Entry{StudentID: "00123456", Name: "小北", Label: "初二", Status: "current"}
	check(t, s.Edit(ctx, admin, student, 0, "录入"))
	snapshot := []byte("学号,姓名,年级\n00123456,小北,初二\n00123457,同学乙,高一")
	p, err := s.Preview(ctx, admin, snapshot, ".csv")
	check(t, err)
	dev, dk := invite(t, s, "", "student", "dev")
	if !dev.manager() {
		t.Fatal("student dev should have access")
	}
	if err = s.Import(ctx, admin, p, nil); !errors.Is(err, stale) {
		t.Fatalf("expected stale preview, got %v", err)
	}
	p, err = s.Preview(ctx, admin, snapshot, ".csv")
	check(t, err)
	check(t, s.Import(ctx, admin, p, nil))
	for _, action := range []string{"reset", "unbind", "ban", "delete", "role"} {
		if _, err = s.Admin(ctx, admin, AdminAction{dev.Sub, action, "user", "测试"}); !errors.Is(err, denied) {
			t.Fatalf("admin action %s: %v", action, err)
		}
	}
	if _, err = s.Admin(ctx, key, AdminAction{dev.Sub, "role", "admin", "测试"}); !errors.Is(err, denied) {
		t.Fatal("student admin not rejected")
	}
	student.Label = "初三"
	check(t, s.Edit(ctx, admin, student, 2, "升年级"))
	check(t, s.Edit(ctx, admin, Entry{StudentID: "00123458", Name: "同学丙", Label: "高一", Status: "current"}, 0, "新增"))
	upload := []byte("学号,姓名,年级\n00123459,同学丁,高一")
	p, err = s.Preview(ctx, admin, upload, ".csv")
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
	if err = s.Import(ctx, admin, p, map[string]string{}); err == nil {
		t.Fatal("missing decision accepted")
	}
	check(t, s.Import(ctx, admin, p, choices))
	rows, err := roster(ctx, s.DB, "ORDER BY r.student_id")
	check(t, err)
	if len(rows) != 4 || rows[1].Status != "alumni" || rows[1].Name != "同学乙" || rows[1].Grade != 10 || !rows[2].Manual || rows[2].Status != "current" {
		t.Fatal("lost roster data")
	}
	a, err := session(ctx, s.DB, dk)
	check(t, err)
	if !a.manager() || a.Enrollment != "alumni" || a.Grade != 9 {
		t.Fatal("alumni dev sync")
	}
	check(t, s.OperatorRole(ctx, "ops", owner.Sub, "交接", false))
	if _, err = s.Admin(ctx, key, AdminAction{a.Sub, "unbind", "", "核实"}); !errors.Is(err, denied) {
		t.Fatal("demoted operator still authorized")
	}
	if err = s.OperatorRole(ctx, "ops", a.Sub, "测试", false); !errors.Is(err, lastDev) {
		t.Fatalf("last dev guard: %v", err)
	}
	check(t, s.OperatorRole(ctx, "ops", owner.Sub, "恢复", true))
	_, err = s.Admin(ctx, key, AdminAction{a.Sub, "unbind", "", "核实"})
	check(t, err)
	a, err = session(ctx, s.DB, dk)
	check(t, err)
	if a.manager() || a.StudentID != "" || a.Name != "" || a.Role != "dev" {
		t.Fatal("bad unbind")
	}
	check(t, s.Rebind(ctx, dk, "00123459", "同学丁"))
	a, err = session(ctx, s.DB, dk)
	check(t, err)
	if !a.manager() {
		t.Fatal("dev did not resume")
	}
	// Only one of two concurrent transitions may leave the last eligible dev.
	result := make(chan error, 2)
	go func() { result <- s.OperatorRole(ctx, "ops", owner.Sub, "交接", false) }()
	go func() { result <- s.OperatorRole(ctx, "ops", a.Sub, "交接", false) }()
	e1, e2 := <-result, <-result
	if !(e1 == nil && errors.Is(e2, lastDev) || e2 == nil && errors.Is(e1, lastDev)) {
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
	key := digest(raw)
	student := Entry{StudentID: "00000009", Name: "示例学生", Label: "直升七年级", Status: "current"}
	check(t, s.Edit(ctx, key, student, 0, "录入"))
	var code string
	s.Send = func(to, body string) error { code = regexp.MustCompile("[0-9]{6}").FindString(body); return nil }
	reg := Registration{Nick: "example_student", Email: random() + "@example.org", Password: random(), StudentID: student.StudentID, Name: student.Name, Accepted: true}
	register := func() string {
		t.Helper()
		check(t, s.SendCode(ctx, "register", reg.Email))
		reg.Code = code
		id, err := s.Register(ctx, reg)
		check(t, err)
		if _, err = s.Register(ctx, reg); err == nil {
			t.Fatal("reused code")
		}
		return id
	}
	id := register()
	get := func(p string) string {
		t.Helper()
		r, err := s.Login(ctx, reg.Nick, p)
		check(t, err)
		return digest(r)
	}
	first, second := get(reg.Password), get(reg.Password)
	newPass := random()
	check(t, s.Update(ctx, first, "password", reg.Password, newPass, ""))
	if _, err := session(ctx, s.DB, second); err == nil {
		t.Fatal("old device still active")
	}
	link, err := s.Admin(ctx, key, AdminAction{id, "reset", "", "核实"})
	check(t, err)
	_, err = session(ctx, s.DB, first)
	check(t, err)
	check(t, s.Reset(ctx, link, "", "", reg.Password))
	if _, err = session(ctx, s.DB, first); err == nil {
		t.Fatal("reset did not log out")
	}
	if err = s.Reset(ctx, link, "", "", newPass); err == nil {
		t.Fatal("reused link")
	}
	_, err = s.Admin(ctx, key, AdminAction{id, "ban", "", "暂停"})
	check(t, err)
	student.Name = "新姓名"
	check(t, s.Edit(ctx, key, student, 1, "同步"))
	if _, err = s.Login(ctx, reg.Nick, reg.Password); err == nil {
		t.Fatal("roster unbanned user")
	}
	_, err = s.Admin(ctx, key, AdminAction{id, "delete", "", "确认"})
	check(t, err)
	reg.Name = student.Name
	// Move only this fixture's cooldown forward to simulate registration after 60 seconds.
	check(t, s.Redis.Del(ctx, "auth:quota:"+s.mac("resend:"+strings.ToLower(reg.Email))).Err())
	if register() == id {
		t.Fatal("reused sub")
	}
	var audit string
	check(t, s.DB.QueryRow(ctx, "SELECT string_agg(row_to_json(a)::text,',') FROM audit_log a").Scan(&audit))
	for _, pii := range []string{student.Name, reg.Nick, reg.Email, reg.Password, student.StudentID, link} {
		if strings.Contains(audit, pii) {
			t.Fatal("personal value in audit")
		}
	}
	if _, err = s.DB.Exec(ctx, "UPDATE audit_log SET reason='edited'"); err == nil {
		t.Fatal("audit writable")
	}
}

func proofFor(t *testing.T, s *Service) string {
	t.Helper()
	p, err := s.challenge()
	check(t, err)
	sol, err := altcha.SolveChallenge(p.Challenge, p.Salt, altcha.SHA256, int(p.MaxNumber), 0, nil)
	check(t, err)
	raw, err := json.Marshal(altcha.Payload{Algorithm: p.Algorithm, Salt: p.Salt, Signature: p.Signature, Challenge: p.Challenge, Number: int64(sol.Number)})
	check(t, err)
	return string(raw)
}

func TestVerification(t *testing.T) {
	s, _, a := fixture(t)
	ctx := t.Context()
	proof := proofFor(t, s)
	check(t, s.proof(ctx, proof))
	if s.proof(ctx, proof) == nil {
		t.Fatal("challenge replay")
	}
	var code string
	s.Send = func(to, body string) error { code = regexp.MustCompile("[0-9]{6}").FindString(body); return nil }
	email := random() + "@example.org"
	check(t, s.SendCode(ctx, "register", email))
	if s.SendCode(ctx, "register", email) == nil {
		t.Fatal("cooldown missing")
	}
	for range 5 {
		if s.verifyCode(ctx, "register", email, "incorrect") == nil {
			t.Fatal("wrong code")
		}
	}
	if s.verifyCode(ctx, "register", email, code) == nil {
		t.Fatal("attempt limit ignored")
	}
	for i := 0; i < 10; i++ {
		who := a.Nick
		if i%2 == 0 {
			who = a.Email
		}
		if _, err := s.Login(ctx, who, "wrong"); !errors.Is(err, badLogin) {
			t.Fatal(err)
		}
	}
	if s.Redis.Exists(ctx, "auth:lock:"+a.Sub).Val() != 1 {
		t.Fatal("account lock missing")
	}
}

func TestWebSignup(t *testing.T) {
	s, raw, _ := fixture(t)
	ctx := t.Context()
	check(t, s.Edit(ctx, digest(raw), Entry{StudentID: "00000010", Name: "小北", Label: "高一", Status: "current"}, 0, "测试"))
	h := s.Handler()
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
	email := random() + "@example.org"
	if r := post("/code", url.Values{"email": {email}, "purpose": {"register"}, "age": {"yes"}, "privacy": {privacyVersion}, "terms": {termsVersion}, "student_id": {"00000010"}, "name": {"小北"}}); r.Code != 200 {
		t.Fatal(r.Code)
	}
	pass := random()
	form := url.Values{"age": {"yes"}, "terms": {termsVersion}, "privacy": {privacyVersion}, "student_id": {"00000010"}, "name": {"小北"}, "nickname": {"testUser"}, "password": {pass}, "email": {email}, "code": {code}}
	if r := post("/register", form); r.Code != 303 {
		t.Fatalf("register %d", r.Code)
	}
	r := post("/login", url.Values{"login": {email}, "password": {pass}})
	if r.Code != 303 || r.Result().Cookies()[0].Name != cookieName {
		t.Fatalf("login %d", r.Code)
	}
}

func TestContactAndRecovery(t *testing.T) {
	s, raw, a := fixture(t)
	ctx, key := t.Context(), digest(raw)
	var code string
	s.Send = func(to, body string) error { code = regexp.MustCompile("[0-9]{6}").FindString(body); return nil }
	email := random() + "@example.org"
	// Give the fixture a known password for the self-service workflows.
	pass := random()
	hash, err := passwordHash(pass)
	check(t, err)
	_, err = s.DB.Exec(ctx, "UPDATE accounts SET password_hash=$1 WHERE sub=$2", hash, a.Sub)
	check(t, err)
	check(t, s.SendCode(ctx, "email:"+a.Sub, email))
	check(t, s.Update(ctx, key, "email", pass, email, code))
	check(t, s.Update(ctx, key, "nickname", pass, "changed", ""))
	a, err = session(ctx, s.DB, key)
	check(t, err)
	if a.Nick != "changed" || !a.Verified || a.Email != email {
		t.Fatal("profile did not update")
	}
	send := func() string {
		t.Helper()
		check(t, s.Redis.Del(ctx, "auth:quota:"+s.mac("resend:"+strings.ToLower(email))).Err())
		check(t, s.SendCode(ctx, "recover", email))
		return code
	}
	staleCode := send()
	check(t, s.Update(ctx, key, "password", pass, random(), ""))
	if err = s.Reset(ctx, "", email, staleCode, pass); err != expired {
		t.Fatal("recovery code survived password change")
	}
	recovered := random()
	check(t, s.Reset(ctx, "", email, send(), recovered))
	if _, err = session(ctx, s.DB, key); err == nil {
		t.Fatal("recovery kept a session")
	}
	for range 11 {
		raw, err = s.Login(ctx, email, recovered)
		check(t, err)
	}
	var n int
	check(t, s.DB.QueryRow(ctx, "SELECT count(*) FROM sessions WHERE account_id=$1", a.Sub).Scan(&n))
	if n != 10 {
		t.Fatalf("got %d simultaneous sessions", n)
	}
	check(t, s.Logout(ctx, digest(raw), true))
	check(t, s.DB.QueryRow(ctx, "SELECT count(*) FROM sessions WHERE account_id=$1", a.Sub).Scan(&n))
	if n != 0 {
		t.Fatal("logout did not end all sessions")
	}
}
