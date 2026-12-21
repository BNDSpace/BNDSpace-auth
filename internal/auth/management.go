package auth

import (
	"context"
	"slices"
	"strings"

	"bndspace-auth/internal/i18n"
	"bndspace-auth/internal/store"
)

type AdminAction struct{ Target, Action, Role, Reason string }

func (s *Service) Admin(ctx context.Context, key string, input AdminAction) (link string, err error) {
	err = s.manage(ctx, key, func(t *change) error {
		return t.apply(input, &link, false)
	})
	if err == nil {
		s.Drain(ctx)
	}
	return
}

func (s *Service) OperatorRole(ctx context.Context, op, target, reason string, grant bool) error {
	if op == "" {
		return invalid
	}
	role := "user"
	if grant {
		role = "dev"
	}
	return s.write(ctx, "", func(t *change) error {
		t.actor = "ops:" + op
		return t.apply(AdminAction{target, "role", role, reason}, nil, true)
	})
}

func (t *change) apply(input AdminAction, link *string, ops bool) error {
	id, action, role := input.Target, input.Action, input.Role
	b, err := account(t.row(accountQuery+"WHERE a.sub=$1", id))
	if err != nil {
		return err
	}
	if !ops && (!t.user.manages(b) || t.user.Sub == b.Sub) {
		return denied
	}
	if b.Status == "deleted" || strings.TrimSpace(input.Reason) == "" {
		return invalid
	}
	fields := []string{}
	switch action {
	case "role":
		if (!ops && t.user.Role != "dev") || !slices.Contains([]string{"user", "admin", "dev"}, role) ||
			(ops && role == "user" && b.Role != "dev") ||
			(role == "admin" && b.Identity != "staff") || (role != "user" && (b.Status != "normal" || (b.Identity == "student" && b.StudentID == ""))) {
			return denied
		}
		err = t.exec("UPDATE accounts SET privilege=$1 WHERE sub=$2", role, id)
		fields = []string{"privilege:" + b.Role + "->" + role}
		if err == nil {
			err = t.exec("DELETE FROM password_resets WHERE account_id=$1 OR issuer=$1", id)
		}
	case "ban", "unban":
		status := "banned"
		if action == "unban" {
			status = "normal"
		}
		err = t.exec("UPDATE accounts SET status=$1 WHERE sub=$2", status, id)
		fields = []string{"status:" + status}
	case "unbind", "delete":
		if action == "unbind" && b.StudentID == "" {
			return invalid
		}
		err = t.exec(`UPDATE student_profiles SET student_id=NULL,grade=NULL,division=NULL,grade_label=NULL,
   roster_status=NULL,updated_at=now(),deleted_at=CASE WHEN $2 THEN now() ELSE NULL END WHERE account_id=$1`, id, action == "delete")
		if err != nil {
			return err
		}
		fields = []string{"username", "student_id", "grade", "division", "roster_status"}
		if action == "delete" {
			err = t.exec(`UPDATE accounts SET status='deleted',deleted_at=now(),username=NULL,nickname=NULL,email=NULL,email_verified_at=NULL,password_hash=NULL WHERE sub=$1`, id)
			fields = append(fields, "nickname", "email", "status")
		} else {
			err = t.exec("UPDATE accounts SET username=NULL WHERE sub=$1", id)
		}
	case "reset":
		if b.Status != "normal" {
			return denied
		}
		*link = random()
		if err = t.exec("DELETE FROM password_resets WHERE account_id=$1", id); err != nil {
			return err
		}
		err = t.exec("INSERT INTO password_resets(digest,account_id,issuer) VALUES($1,$2,$3)", digest(*link), id, t.user.Sub)
	default:
		return invalid
	}
	if err != nil {
		return err
	}
	if action == "ban" || action == "delete" || action == "unbind" {
		if err = t.exec("DELETE FROM password_resets WHERE account_id=$1 OR issuer=$1", id); err != nil {
			return err
		}
		if err = t.revokeAll(id, "", action == "unbind", true); err != nil {
			return err
		}
	}
	n, err := store.New(t.Tx).UsableDevs(t.ctx)
	if err != nil {
		return err
	}
	if n < 1 {
		return lastDev
	}
	return t.audit(id, action, input.Reason, fields...)
}

type Invite struct{ Email, Name, Identity, Role, Reason string }

func (s *Service) Invite(ctx context.Context, key, op string, in Invite) error {
	if !emailOK(in.Email) || !slices.Contains([]string{"user", "admin", "dev"}, in.Role) || strings.TrimSpace(in.Reason) == "" {
		return invalid
	}
	if in.Identity == "staff" {
		if !validName(in.Name) {
			return invalid
		}
	} else if in.Identity != "student" || op == "" {
		return denied
	}
	token := random()
	err := s.write(ctx, key, func(t *change) error {
		if op != "" && in.Role == "dev" && key == "" {
			t.actor = "ops:" + op
		} else if !t.user.manager() || (in.Role != "user" && t.user.Role != "dev") {
			return denied
		}
		var id string
		err := t.row(`INSERT INTO invitations(digest,email,identity,privilege,username,inviter)
   VALUES($1,$2,$3,$4,nullif($5,''),nullif($6,'')::uuid) RETURNING id::text`, digest(token), in.Email, in.Identity, in.Role, in.Name, t.user.Sub).Scan(&id)
		if err != nil {
			return err
		}
		return t.audit(id, "invite", in.Reason, "identity:"+in.Identity, "privilege:"+in.Role)
	})
	if err != nil {
		return err
	}
	return s.Send(in.Email, i18n.From(ctx).Text("mail.invite", s.Origin+"/invite?token="+token))
}

func (s *Service) CancelInvite(ctx context.Context, key, id string) error {
	return s.manage(ctx, key, func(t *change) error {
		tag, err := t.Exec(ctx, `UPDATE invitations SET cancelled_at=now(),email=NULL,username=NULL WHERE id=$1
   AND used_at IS NULL AND cancelled_at IS NULL AND (privilege='user' OR $2='dev')`, id, t.user.Role)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return denied
		}
		return t.audit(id, "cancel_invite", "")
	})
}
