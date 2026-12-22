package integration

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"bndspace-auth/internal/accounts"
	"bndspace-auth/internal/admin"
	"bndspace-auth/internal/auth"
	"bndspace-auth/internal/problem"
	"bndspace-auth/internal/roster"
	"bndspace-auth/internal/web"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestAdminReadsAndInvitations(t *testing.T) {
	s, raw, dev := fixture(t)
	ctx, key := t.Context(), accounts.Digest(raw)
	manager, managerKey := invite(t, s, key, "staff", "admin")
	member, _ := invite(t, s, key, "staff", "user")
	list, err := s.Accounts.List(ctx, manager, "", "")
	check(t, err)
	if len(list.Items) != 1 || list.Items[0].Sub != member.Sub {
		t.Fatal("admin should only see user accounts")
	}
	if _, err = s.Accounts.List(ctx, member, "", ""); !errors.Is(err, problem.Denied) {
		t.Fatal(err)
	}
	if _, err = s.Roster.List(ctx, member, roster.Filter{}); !errors.Is(err, problem.Denied) {
		t.Fatal(err)
	}
	if _, err = s.Admin.Audit(ctx, member, "", 100); !errors.Is(err, problem.Denied) {
		t.Fatal(err)
	}
	if _, _, err = s.OAuth.Clients(ctx, manager, ""); !errors.Is(err, problem.Denied) {
		t.Fatal(err)
	}

	in := admin.Invite{Email: "pending@example.org", RealName: "示例", Identity: "staff", Privilege: "admin"}
	if err = s.Admin.Invite(ctx, managerKey, in); !errors.Is(err, problem.Denied) {
		t.Fatal(err)
	}
	check(t, s.Admin.Invite(ctx, key, in))
	pending, err := s.Admin.Pending(ctx, dev)
	check(t, err)
	if len(pending) != 1 || pending[0].Email != in.Email {
		t.Fatal("expected pending invitation")
	}
	hidden, err := s.Admin.Pending(ctx, manager)
	check(t, err)
	if len(hidden) != 0 {
		t.Fatal("unexpected privileged invitation")
	}
	if err = s.Admin.CancelInvite(ctx, managerKey, pending[0].ID); !errors.Is(err, problem.Denied) {
		t.Fatal(err)
	}

	handler := web.New(s.App)
	for _, lang := range []string{"en", "zh-CN"} {
		for _, path := range []string{"/account", "/admin/invites", "/admin/audit"} {
			r := httptest.NewRequest(http.MethodGet, path, nil)
			r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: raw})
			r.Header.Set("Accept-Language", lang)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, r)
			body := rec.Body.String()
			if rec.Code != 200 || rec.Header().Get("Content-Language") != lang || !strings.Contains(body, " UTC") {
				t.Errorf("%s %s failed to render timestamps, status %d", lang, path, rec.Code)
			}
			if path == "/admin/invites" && !strings.Contains(body, in.Email) {
				t.Error("pending invitation missing")
			}
		}
	}
	check(t, s.Admin.CancelInvite(ctx, key, pending[0].ID))
	pending, err = s.Admin.Pending(ctx, dev)
	check(t, err)
	if len(pending) != 0 {
		t.Fatal("cancelled invitation still listed")
	}
}

func TestRegistrationTransaction(t *testing.T) {
	s, raw, dev := fixture(t)
	ctx, key := t.Context(), accounts.Digest(raw)
	manager, managerKey := invite(t, s, key, "staff", "admin")
	if err := s.Admin.SetRegistration(ctx, managerKey, "closed"); !errors.Is(err, problem.Denied) {
		t.Fatal(err)
	}
	if _, err := s.Admin.Registration(ctx, manager); !errors.Is(err, problem.Denied) {
		t.Fatal(err)
	}
	// Rejecting the audit record must roll back the preceding settings write.
	_, err := s.owner.Exec(ctx, "ALTER TABLE audit_log ADD CONSTRAINT reject_settings CHECK (action <> 'settings')")
	check(t, err)
	err = s.Admin.SetRegistration(ctx, key, "closed")
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.ConstraintName != "reject_settings" {
		t.Fatalf("expected a rejected settings audit, got %v", err)
	}
	_, err = s.owner.Exec(ctx, "ALTER TABLE audit_log DROP CONSTRAINT reject_settings")
	check(t, err)
	mode, err := s.Admin.Registration(ctx, dev)
	check(t, err)
	if mode != "open" {
		t.Fatal("settings changed despite audit failure")
	}
	check(t, s.Admin.SetRegistration(ctx, key, "closed"))
	if err = s.Auth.SendCode(ctx, "", auth.CodeRequest{Purpose: "register", Accepted: true, StudentID: "00123456", RealName: "小北", Email: "example@example.org"}); !errors.Is(err, problem.Key("errors.registration")) {
		t.Fatal(err)
	}
	events, err := s.Admin.Audit(ctx, dev, "settings", 100)
	check(t, err)
	if len(events.Items) != 1 || events.Items[0].Actor != dev.Sub || events.Items[0].Target != "registration" ||
		len(events.Items[0].Fields) != 1 || events.Items[0].Fields[0] != "closed" {
		t.Fatal("expected one committed settings event")
	}
	var hasReason bool
	check(t, s.DB.QueryRow(ctx, `SELECT EXISTS (
		SELECT FROM information_schema.columns
		WHERE table_schema = current_schema() AND table_name = 'audit_log' AND column_name = 'reason'
	)`).Scan(&hasReason))
	if hasReason {
		t.Fatal("audit_log must not have a reason column")
	}
}

func TestAuditReferenceSearch(t *testing.T) {
	s, raw, dev := fixture(t)
	ctx := t.Context()
	check(t, s.Admin.SetRegistration(ctx, accounts.Digest(raw), "closed"))
	handler := web.New(s.App)
	search := func(q string) string {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "/admin/audit?q="+url.QueryEscape(q), nil)
		r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: raw})
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, r)
		if rec.Code != http.StatusOK {
			t.Fatal(rec.Code)
		}
		return rec.Body.String()
	}
	page := search("")
	ref := regexp.MustCompile(`<code>(#[a-f0-9]{12})</code>`).FindStringSubmatch(page)
	if len(ref) != 2 || ref[1] != "#"+accounts.Digest(dev.Sub)[:12] || strings.Contains(page, dev.Sub) {
		t.Fatal("audit references must preserve the existing format without displaying UUIDs")
	}
	for _, q := range []string{ref[1], dev.Sub} {
		events, err := s.Admin.Audit(ctx, dev, q, 100)
		check(t, err)
		if len(events.Items) != 2 || events.Items[0].ActorRef != ref[1] || events.Items[1].TargetRef != ref[1] {
			t.Fatal("expected both actor and target matches")
		}
		older, err := s.Admin.Audit(ctx, dev, q, events.Items[0].ID)
		check(t, err)
		if len(older.Items) != 1 || older.Items[0].Action != "bootstrap" {
			t.Fatal("reference filter lost the pagination cursor")
		}
	}
	if body := search(ref[1]); !strings.Contains(body, "bootstrap") || !strings.Contains(body, "registration") {
		t.Fatal("copying the displayed reference into the form lost matching events")
	}
	if body := search("ops:test"); !strings.Contains(body, "bootstrap") || strings.Contains(body, "<code>registration</code>") {
		t.Fatal("non-UUID actor label did not match exactly")
	}
	if strings.Contains(search(ref[1][:9]), "bootstrap") {
		t.Fatal("partial reference matched")
	}
}
