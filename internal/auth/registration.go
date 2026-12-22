package auth

import (
	"context"

	"bndspace-auth/internal/accounts"
	"bndspace-auth/internal/problem"
	"bndspace-auth/internal/roster"
	"bndspace-auth/internal/store"
)

func (s *Service) Invitation(ctx context.Context, raw string) (store.InvitationInfoRow, error) {
	return s.db.InvitationInfo(ctx, accounts.Digest(raw))
}

func registrationOpen(ctx context.Context, t *accounts.Change) error {
	mode, err := t.Q.GetRegistration(ctx)
	if err != nil {
		return err
	}
	if mode != "open" {
		return problem.Key("errors.registration")
	}
	return nil
}

// Check the same enrollment conditions before sending mail and again at commit.
func (s *Service) checkRegistration(ctx context.Context, accepted bool, id, name string) error {
	if !accepted {
		return problem.Key("errors.agreements")
	}
	return s.accounts.Anonymous(ctx, func(t *accounts.Change) error {
		if err := registrationOpen(ctx, t); err != nil {
			return err
		}
		_, err := roster.Match(ctx, t, id, name)
		return err
	})
}

type Registration struct {
	Nickname, Email, Password, RealName, StudentID, Code, Invitation string
	Accepted                                                         bool
}

func (s *Service) Register(ctx context.Context, in Registration) (string, error) {
	if !in.Accepted || !accounts.ValidNickname(in.Nickname) {
		return "", problem.Invalid
	}
	if in.Invitation == "" {
		if !accounts.ValidEmail(in.Email) {
			return "", problem.Invalid
		}
		if err := s.verifyCode(ctx, "register", in.Email, in.Code); err != nil {
			return "", err
		}
	}
	hash, err := passwordHash(in.Password)
	if err != nil {
		return "", err
	}
	var sub string
	err = s.accounts.Anonymous(ctx, func(t *accounts.Change) error {
		identity, role := "student", "user"
		if in.Invitation != "" {
			token := accounts.Digest(in.Invitation)
			invite, err := t.Q.InvitationForUpdate(ctx, token)
			if err != nil {
				return problem.Expired
			}
			in.Email, identity, role = invite.Email, invite.Identity, invite.Privilege
			if invite.Inviter != "" {
				a, err := t.Lookup(invite.Inviter)
				if err != nil || !a.Manager() || (role != "user" && !a.Developer()) {
					return problem.Denied
				}
			}
			if identity == "staff" {
				in.RealName = invite.Username
			}
			if err = t.Q.ConsumeInvitation(ctx, token); err != nil {
				return err
			}
		} else if err := registrationOpen(ctx, t); err != nil {
			return err
		}
		var e roster.Entry
		if identity == "student" {
			var err error
			e, err = roster.Match(ctx, t, in.StudentID, in.RealName)
			if err != nil {
				return err
			}
		}
		var err error
		sub, err = create(ctx, t, in, identity, role, hash, e)
		if err != nil {
			return err
		}
		if err = t.AcceptAgreements(sub); err != nil {
			return err
		}
		t.Actor = sub
		if in.Invitation != "" {
			return t.Audit(sub, "accept_invitation", "privilege")
		}
		return t.Audit(sub, "register", "student_id")
	})
	return sub, err
}

func create(ctx context.Context, t *accounts.Change, in Registration, identity, role, hash string, e roster.Entry) (string, error) {
	id, err := t.Q.CreateAccount(ctx, store.CreateAccountParams{Identity: identity, Privilege: role, Username: in.RealName, Nickname: in.Nickname, Email: in.Email, PasswordHash: hash})
	if err != nil {
		return "", err
	}
	if identity == "student" {
		return id, roster.Bind(ctx, t, id, e)
	}
	return id, t.Q.CreateStaffProfile(ctx, id)
}

func (s *Service) Bootstrap(ctx context.Context, op string, in Registration) error {
	if op == "" || !accounts.ValidNickname(in.Nickname) || !accounts.ValidEmail(in.Email) || !accounts.ValidName(in.RealName) {
		return problem.Invalid
	}
	hash, err := passwordHash(in.Password)
	if err != nil {
		return err
	}
	return s.accounts.Anonymous(ctx, func(t *accounts.Change) error {
		empty, err := t.Q.EmptyDirectory(ctx)
		if err != nil {
			return err
		}
		if !empty {
			return problem.Denied
		}
		t.Actor = "ops:" + op
		id, err := create(ctx, t, in, "staff", "dev", hash, roster.Entry{})
		if err != nil {
			return err
		}
		return t.Audit(id, "bootstrap", "privilege")
	})
}
