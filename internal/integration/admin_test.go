package integration

import (
	"errors"
	"net/http"
	"net/http/httptest"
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
	if len(list) != 1 || list[0].Sub != member.Sub {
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

	in := admin.Invite{Email: "pending@example.org", Name: "示例", Identity: "staff", Role: "admin"}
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
	if err = s.Auth.SendCode(ctx, "", auth.CodeRequest{Purpose: "register", Accepted: true, StudentID: "00123456", Name: "小北", Email: "example@example.org"}); !errors.Is(err, problem.Key("errors.registration")) {
		t.Fatal(err)
	}
	events, err := s.Admin.Audit(ctx, dev, "settings", 100)
	check(t, err)
	if len(events) != 1 || events[0].Actor != dev.Sub || events[0].Target != "registration" ||
		len(events[0].Fields) != 1 || events[0].Fields[0] != "closed" {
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
