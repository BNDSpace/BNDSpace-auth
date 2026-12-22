package admin

import (
	"context"
	"slices"

	"bndspace-auth/internal/accounts"
	"bndspace-auth/internal/oauth/revocation"
	"bndspace-auth/internal/problem"
	"bndspace-auth/internal/store"
)

type Service struct {
	directory   *accounts.Directory
	db          *store.Queries
	revocations *revocation.Queue
	origin      string
	send        func(to, body string) error
}

func New(directory *accounts.Directory, db *store.Queries, revocations *revocation.Queue, origin string, send func(string, string) error) *Service {
	return &Service{directory: directory, db: db, revocations: revocations, origin: origin, send: send}
}

type Action struct{ Target, Action, Privilege string }

func (s *Service) Apply(ctx context.Context, key string, input Action) (link string, err error) {
	err = s.directory.Manage(ctx, key, func(t *accounts.Change) error {
		return apply(ctx, t, input, &link, false)
	})
	if err == nil {
		s.revocations.Drain(ctx)
	}
	return
}

func (s *Service) OperatorPrivilege(ctx context.Context, op, target string, grant bool) error {
	if op == "" {
		return problem.Invalid
	}
	role := "user"
	if grant {
		role = "dev"
	}
	return s.directory.Anonymous(ctx, func(t *accounts.Change) error {
		t.Actor = "ops:" + op
		return apply(ctx, t, Action{Target: target, Action: "role", Privilege: role}, nil, true)
	})
}

func apply(ctx context.Context, t *accounts.Change, input Action, link *string, ops bool) error {
	id, action, role := input.Target, input.Action, input.Privilege
	b, err := t.Lookup(id)
	if err != nil {
		return err
	}
	if !ops && (!t.User.Manages(b) || t.User.Sub == b.Sub) {
		return problem.Denied
	}
	if b.Status == "deleted" {
		return problem.Invalid
	}
	fields := []string{}
	switch action {
	case "role":
		if (!ops && t.User.Privilege != "dev") || !slices.Contains([]string{"user", "admin", "dev"}, role) ||
			(ops && role == "user" && b.Privilege != "dev") ||
			(role == "admin" && b.Identity != "staff") || (role != "user" && (b.Status != "normal" || (b.Identity == "student" && b.StudentID == ""))) {
			return problem.Denied
		}

		err = t.Q.SetPrivilege(ctx, store.SetPrivilegeParams{Sub: id, Privilege: role})
		fields = []string{"privilege:" + b.Privilege + "->" + role}
	case "ban", "unban":
		status := "banned"
		if action == "unban" {
			status = "normal"
		}
		err = t.Q.SetStatus(ctx, store.SetStatusParams{Sub: id, Status: status})
		fields = []string{"status:" + status}
	case "unbind", "delete":
		if action == "unbind" && b.StudentID == "" {
			return problem.Invalid
		}
		if b.Identity == "staff" {
			err = t.Q.DeleteStaffProfile(ctx, id)
			fields = []string{"real_name"}
		} else if b.StudentID != "" {
			err = t.Q.UnbindStudent(ctx, id)
			fields = []string{"real_name", "student_id", "grade", "division", "roster_status"}
		}
		if err != nil {
			return err
		}
		if action == "delete" {
			err = t.Q.DeleteAccount(ctx, id)
			fields = append(fields, "nickname", "email", "status")
		}
	case "reset":
		if b.Status != "normal" {
			return problem.Denied
		}
		*link = accounts.Random()
		if err = t.Q.ClearResets(ctx, store.ClearResetsParams{Sub: id}); err != nil {
			return err
		}
		err = t.Q.IssueReset(ctx, store.IssueResetParams{Digest: accounts.Digest(*link), Sub: id, Issuer: t.User.Sub})
	default:
		return problem.Invalid
	}
	if err != nil {
		return err
	}
	invalidate := action == "ban" || action == "delete" || action == "unbind"
	if action == "role" || invalidate {
		if err = t.Q.ClearResets(ctx, store.ClearResetsParams{Sub: id, IncludeIssued: true}); err != nil {
			return err
		}
	}
	if invalidate {
		policy := revocation.Policy{KeepAllSessions: action == "unbind", ForgetGrants: true}
		if err = revocation.Invalidate(ctx, t, id, policy); err != nil {
			return err
		}
	}
	n, err := t.Q.UsableDevs(ctx)
	if err != nil {
		return err
	}
	if n < 1 {
		return problem.LastDev
	}
	return t.Audit(id, action, fields...)
}
