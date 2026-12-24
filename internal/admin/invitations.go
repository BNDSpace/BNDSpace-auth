package admin

import (
	"context"
	"slices"

	"bndspace-auth/internal/accounts"
	"bndspace-auth/internal/i18n"
	"bndspace-auth/internal/problem"
	"bndspace-auth/internal/store"
)

// Inviter needs only an account directory and a mail delivery channel.
type Inviter struct {
	directory *accounts.Directory
	origin    string
	send      func(to, body string) error
}

func NewInviter(directory *accounts.Directory, origin string, send func(to, body string) error) *Inviter {
	return &Inviter{directory: directory, origin: origin, send: send}
}

type Invite struct{ Email, RealName, Identity, Privilege string }

func (s *Service) Pending(ctx context.Context, viewer accounts.Account) ([]store.PendingInvitationsRow, error) {
	if !viewer.Manager() {
		return nil, problem.Denied
	}
	return s.db.PendingInvitations(ctx, viewer.Developer())
}

func (s *Inviter) Invite(ctx context.Context, key string, in Invite) error {
	if in.Identity != "staff" {
		return problem.Denied
	}
	return s.invite(ctx, key, "", in)
}

// InviteDev is only used by the operator CLI. It always creates a dev invitation.
func (s *Inviter) InviteDev(ctx context.Context, op string, in Invite) error {
	if op == "" {
		return problem.Denied
	}
	in.Privilege = "dev"
	return s.invite(ctx, "", op, in)
}

func (s *Inviter) invite(ctx context.Context, key, op string, in Invite) error {
	if !accounts.ValidEmail(in.Email) || !slices.Contains([]string{"user", "admin", "dev"}, in.Privilege) {
		return problem.Invalid
	}
	if in.Identity == "staff" {
		if !accounts.ValidName(in.RealName) {
			return problem.Invalid
		}
	} else if in.Identity != "student" || op == "" {
		return problem.Denied
	}
	token := accounts.Random()

	save := func(t *accounts.Change) error {
		if op != "" {
			t.Actor = "ops:" + op
		} else if in.Privilege != "user" && !t.User.Developer() {
			return problem.Denied
		}
		id, err := t.Q.CreateInvitation(ctx, store.CreateInvitationParams{Digest: accounts.Digest(token), Email: in.Email, Identity: in.Identity, Privilege: in.Privilege, RealName: in.RealName, Inviter: t.User.Sub})
		if err != nil {
			return err
		}
		return t.Audit(id, "invite", "identity:"+in.Identity, "privilege:"+in.Privilege)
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
	return s.sendInvite(ctx, in.Email, token)
}

func (s *Inviter) sendInvite(ctx context.Context, email, token string) error {
	return s.send(email, i18n.From(ctx).Text("mail.invite", s.origin+"/invite?token="+token))
}

type Reassignment struct{ StudentID, Holder, Email string }

// Reassign takes a student record from whoever holds it and invites the
// rightful student. Until the invitation is used, cancelled or expired, no one
// else can claim the record. Holder is the account the administrator saw.
func (s *Service) Reassign(ctx context.Context, key string, in Reassignment) error {
	if !accounts.ValidEmail(in.Email) {
		return problem.Invalid
	}
	token := accounts.Random()
	err := s.directory.Manage(ctx, key, func(t *accounts.Change) error {
		rows, err := t.Q.ListRoster(ctx, store.ListRosterParams{StudentID: in.StudentID})
		if err != nil {
			return err
		}
		if in.StudentID == "" || len(rows) != 1 || rows[0].RosterStatus != "current" {
			return problem.Invalid
		}
		if rows[0].Sub != in.Holder {
			return problem.Stale
		}
		// The invitation creates an account, so an address in use would hold
		// the record for a link that can never work.
		used, err := t.Q.EmailInUse(ctx, in.Email)
		if err != nil {
			return err
		}
		if used {
			return problem.Key("errors.duplicate")
		}
		if in.Holder != "" {
			if err = apply(ctx, t, Action{Target: in.Holder, Action: "reassign"}, nil, false); err != nil {
				return err
			}
		}
		if err = t.Q.CancelStudentInvitations(ctx, in.StudentID); err != nil {
			return err
		}
		id, err := t.Q.CreateInvitation(ctx, store.CreateInvitationParams{Digest: accounts.Digest(token), Email: in.Email,
			Identity: "student", Privilege: "user", Inviter: t.Actor, StudentID: in.StudentID})
		if err != nil {
			return err
		}
		if err = t.Audit(rows[0].ID, "roster.reassign", "account_id"); err != nil {
			return err
		}
		return t.Audit(id, "invite", "identity:student", "privilege:user")
	})
	if err != nil {
		return err
	}
	s.revocations.Drain(ctx)
	return s.sendInvite(ctx, in.Email, token)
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
		return t.Audit(id, "cancel_invite")
	})
}
