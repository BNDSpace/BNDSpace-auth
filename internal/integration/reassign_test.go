package integration

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"bndspace-auth/internal/accounts"
	"bndspace-auth/internal/admin"
	"bndspace-auth/internal/auth"
	"bndspace-auth/internal/problem"
	"bndspace-auth/internal/roster"
	"bndspace-auth/internal/web"
)

func TestReassignStudent(t *testing.T) {
	s, raw, dev := fixture(t)
	ctx, key := t.Context(), accounts.Digest(raw)
	student := roster.Entry{StudentID: "00123456", RealName: "小北", Label: "初二", RosterStatus: "current"}
	check(t, s.Roster.Edit(ctx, key, student, 0))
	wrong, wrongKey := invite(t, s, "", "student", "dev")
	_, managerKey := invite(t, s, key, "staff", "admin")

	var token string
	s.Send = func(to, body string) error { _, token, _ = strings.Cut(body, "?token="); return nil }
	in := admin.Reassignment{StudentID: student.StudentID, Holder: wrong.Sub, Email: accounts.Random() + "@example.org"}
	if err := s.Admin.Reassign(ctx, managerKey, in); !errors.Is(err, problem.Denied) {
		t.Fatalf("admin took a developer's record: %v", err)
	}
	if err := s.Admin.Reassign(ctx, key, admin.Reassignment{StudentID: in.StudentID, Email: in.Email}); !errors.Is(err, problem.Stale) {
		t.Fatalf("outdated page accepted: %v", err)
	}
	if _, err := s.Admin.Apply(ctx, key, admin.Action{Target: wrong.Sub, Action: "reassign"}); !errors.Is(err, problem.Invalid) {
		t.Fatalf("reassigned without an invitation: %v", err)
	}

	if err := s.Admin.Reassign(ctx, key, admin.Reassignment{StudentID: in.StudentID, Holder: wrong.Sub, Email: strings.ToUpper(dev.Email)}); !errors.Is(err, problem.Key("errors.duplicate")) {
		t.Fatalf("invited an address that already has an account: %v", err)
	}
	_, err := s.DB.Exec(ctx, "INSERT INTO clients(id,name,public,redirects,scopes) VALUES ('granted','App',true,'{https://app.example.org/cb}','{openid}')")
	check(t, err)
	_, err = s.DB.Exec(ctx, "INSERT INTO app_grants(account_id,client_id,scopes,approved,offline_approved) VALUES ($1,'granted','{openid}','{openid}','{}')", wrong.Sub)
	check(t, err)

	h := web.New(s.App)
	post := func(form url.Values) *httptest.ResponseRecorder {
		t.Helper()
		form.Set("csrf", s.Auth.CSRF("csrf-cookie", key))
		r := httptest.NewRequest("POST", "/admin/reassign", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", s.Origin)
		r.AddCookie(&http.Cookie{Name: "__Host-csrf", Value: "csrf-cookie"})
		r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: raw})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec
	}
	form := url.Values{"student_id": {in.StudentID}, "holder": {in.Holder}, "email": {in.Email}, "confirm": {"yes"}}
	if r := post(form); r.Code != 303 || token == "" {
		t.Fatalf("reassign: %d", r.Code)
	}
	if _, err := s.Accounts.Session(ctx, wrongKey); err == nil {
		t.Fatal("previous holder is still signed in")
	}
	var grants int
	check(t, s.DB.QueryRow(ctx, "SELECT count(*) FROM app_grants WHERE account_id=$1", wrong.Sub).Scan(&grants))
	if grants != 0 {
		t.Fatal("previous holder kept access to an app")
	}
	old, err := s.Accounts.List(ctx, dev, wrong.Sub, "")
	check(t, err)
	if len(old.Items) != 1 || old.Items[0].StudentID != "" || old.Items[0].Privilege != "user" {
		t.Fatal("previous holder kept the record or role")
	}

	// The previous holder knows the right details but cannot claim them again.
	if err = s.Auth.SendCode(ctx, "", auth.CodeRequest{Purpose: "register", Email: "again@example.org", Accepted: true, StudentID: student.StudentID, RealName: student.RealName}); !errors.Is(err, problem.MatchFailed) {
		t.Fatalf("held record offered for registration: %v", err)
	}
	_, err = s.DB.Exec(ctx, "INSERT INTO sessions(digest,account_id,expires_at) VALUES ($1,$2,now()+interval '1 hour')", accounts.Digest("back"), wrong.Sub)
	check(t, err)
	if err = s.Roster.Rebind(ctx, accounts.Digest("back"), student.StudentID, student.RealName); !errors.Is(err, problem.MatchFailed) {
		t.Fatalf("held record linked again: %v", err)
	}

	// A second request replaces the first link.
	first := token
	in.Holder = ""
	check(t, s.Admin.Reassign(ctx, key, in))
	other := roster.Entry{StudentID: "00123457", RealName: "小南", Label: "初二", RosterStatus: "current"}
	check(t, s.Roster.Edit(ctx, key, other, 0))
	reg := auth.Registration{Invitation: first, Nickname: "rightful", Password: accounts.Random(), Accepted: true, StudentID: student.StudentID, RealName: student.RealName}
	if _, err = s.Auth.Register(ctx, reg); !errors.Is(err, problem.Expired) {
		t.Fatalf("replaced link still works: %v", err)
	}
	reg.Invitation, reg.StudentID, reg.RealName = token, other.StudentID, other.RealName
	if _, err = s.Auth.Register(ctx, reg); !errors.Is(err, problem.MatchFailed) {
		t.Fatalf("invitation claimed a different student: %v", err)
	}
	reg.StudentID, reg.RealName = student.StudentID, student.RealName
	sub, err := s.Auth.Register(ctx, reg)
	check(t, err)
	rows, err := s.Roster.List(ctx, dev, roster.Filter{Search: student.StudentID})
	check(t, err)
	if len(rows.Items) != 1 || rows.Items[0].Sub != sub || rows.Items[0].Privilege != "user" {
		t.Fatal("record did not reach the invited student")
	}

	// An unused invitation stops holding the record once it expires.
	in.StudentID, in.Email = other.StudentID, accounts.Random()+"@example.org"
	check(t, s.Admin.Reassign(ctx, key, in))
	req := auth.CodeRequest{Purpose: "register", Email: accounts.Random() + "@example.org", Accepted: true, StudentID: other.StudentID, RealName: other.RealName}
	if err = s.Auth.SendCode(ctx, "", req); !errors.Is(err, problem.MatchFailed) {
		t.Fatal(err)
	}
	_, err = s.owner.Exec(ctx, "UPDATE invitations SET expires_at=now() WHERE student_id=$1", other.StudentID)
	check(t, err)
	check(t, s.Auth.SendCode(ctx, "", req))
}

func TestStudentMatchLimit(t *testing.T) {
	s, raw, _ := fixture(t)
	ctx := t.Context()
	// Redis is shared between tests, so use a name and IDs nobody else does.
	name := accounts.Random()[:20]
	student := roster.Entry{StudentID: "00777001", RealName: name, Label: "初二", RosterStatus: "current"}
	check(t, s.Roster.Edit(ctx, accounts.Digest(raw), student, 0))
	s.Send = func(string, string) error { return nil }
	try := func(id, name string) error {
		return s.Auth.SendCode(ctx, "", auth.CodeRequest{Purpose: "register", Email: accounts.Random() + "@example.org", Accepted: true, StudentID: id, RealName: name})
	}
	// Correct details never count.
	for range 12 {
		check(t, try(student.StudentID, name))
	}
	// Parallel guesses at one name cannot exceed the limit.
	result := make(chan error, 30)
	for range 30 {
		go func() { result <- try("00777002", name) }()
	}
	wrong := 0
	for range 30 {
		switch err := <-result; {
		case errors.Is(err, problem.MatchFailed):
			wrong++
		case !errors.Is(err, problem.Limited):
			t.Fatal(err)
		}
	}
	if wrong != 10 {
		t.Fatalf("%d guesses were answered", wrong)
	}
	if err := try(student.StudentID, name); !errors.Is(err, problem.Limited) {
		t.Fatalf("guessing IDs for one name was not limited: %v", err)
	}
	if err := try(student.StudentID, "someone else"+name); !errors.Is(err, problem.MatchFailed) {
		t.Fatalf("an unused ID was limited: %v", err)
	}

	// Cancelled requests must not give back wrong guesses.
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	for range 10 {
		if s.Auth.LimitMatch(cancelled, "00777002", name, func() error { return nil }) == nil {
			t.Fatal("cancelled request succeeded")
		}
	}
	if err := try(student.StudentID, name); !errors.Is(err, problem.Limited) {
		t.Fatalf("cancelled requests reset the limit: %v", err)
	}

	// Others' guesses do not block an invited student, whose own are limited.
	var token string
	s.Send = func(to, body string) error { _, token, _ = strings.Cut(body, "?token="); return nil }
	check(t, s.Admin.Reassign(ctx, accounts.Digest(raw), admin.Reassignment{StudentID: student.StudentID, Email: accounts.Random() + "@example.org"}))
	register := func(name string) error {
		_, err := s.Auth.Register(ctx, auth.Registration{Invitation: token, Nickname: accounts.Random()[:12], Password: accounts.Random(), Accepted: true, StudentID: student.StudentID, RealName: name})
		return err
	}
	for range 9 {
		if err := register("wrong"); !errors.Is(err, problem.MatchFailed) {
			t.Fatal(err)
		}
	}
	check(t, register(name))
}
