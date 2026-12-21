package admin

import (
	"context"
	"slices"
	"strings"

	"bndspace-auth/internal/accounts"
	"bndspace-auth/internal/i18n"
	"bndspace-auth/internal/problem"
	"bndspace-auth/internal/store"
)

type Invite struct{ Email, Name, Identity, Role, Reason string }

func (s *Service) Pending(ctx context.Context, viewer accounts.Account) ([]store.PendingInvitationsRow, error) {
	if !viewer.Manager() {
		return nil, problem.Denied
	}
	return s.db.PendingInvitations(ctx, viewer.Developer())
}

func (s *Service) Invite(ctx context.Context, key string, in Invite) error {
	if in.Identity != "staff" {
		return problem.Denied
	}
	return s.invite(ctx, key, "", in)
}

// InviteDev is only used by the operator CLI. It always creates a dev invitation.
func (s *Service) InviteDev(ctx context.Context, op string, in Invite) error {
	if op == "" {
		return problem.Denied
	}
	in.Role = "dev"
	return s.invite(ctx, "", op, in)
}

func (s *Service) invite(ctx context.Context, key, op string, in Invite) error {
	if !accounts.ValidEmail(in.Email) || !slices.Contains([]string{"user", "admin", "dev"}, in.Role) || strings.TrimSpace(in.Reason) == "" {
		return problem.Invalid
	}
	if in.Identity == "staff" {
		if !accounts.ValidName(in.Name) {
			return problem.Invalid
		}
	} else if in.Identity != "student" || op == "" {
		return problem.Denied
	}
	token := accounts.Random()

	save := func(t *accounts.Change) error {
		if op != "" {
			t.Actor = "ops:" + op
		} else if in.Role != "user" && !t.User.Developer() {
			return problem.Denied
		}
		id, err := t.Q.CreateInvitation(ctx, store.CreateInvitationParams{Digest: accounts.Digest(token), Email: in.Email, Identity: in.Identity, Privilege: in.Role, Username: in.Name, Inviter: t.User.Sub})
		if err != nil {
			return err
		}
		return t.Audit(id, "invite", in.Reason, "identity:"+in.Identity, "privilege:"+in.Role)
	}
	var err error
	if op != "" {
		err = s.directory.Anonymous(ctx, save)
	} else {
		err = s.directory.Manage(ctx, key, save)
	}
	if err != nil {
		return err
	}
	return s.send(in.Email, i18n.From(ctx).Text("mail.invite", s.origin+"/invite?token="+token))
}

func (s *Service) CancelInvite(ctx context.Context, key, id string) error {
	return s.directory.Manage(ctx, key, func(t *accounts.Change) error {
		n, err := t.Q.CancelInvitation(ctx, store.CancelInvitationParams{ID: id, IsDev: t.User.Developer()})
		if err != nil {
			return err
		}
		if n != 1 {
			return problem.Denied
		}
		return t.Audit(id, "cancel_invite", "")
	})
}
