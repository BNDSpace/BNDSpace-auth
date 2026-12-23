package auth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"bndspace-auth/internal/accounts"
	"bndspace-auth/internal/problem"
	"bndspace-auth/internal/roster"
	"bndspace-auth/internal/store"

	"github.com/redis/go-redis/v9"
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

var refund = redis.NewScript(`if tonumber(redis.call('GET',KEYS[1]) or '0')>0 then return redis.call('DECR',KEYS[1]) end return 0`)

// LimitMatch bounds wrong guesses at a student's name and ID. Counting the name
// as well as the ID stops someone from trying many IDs for a name they know.
func (s *Service) LimitMatch(ctx context.Context, id, name string, attempt func() error) error {
	return s.limitGuesses(ctx, attempt, "match:id:"+id, "match:name:"+name)
}

// limitGuesses counts each attempt before it runs, so parallel guesses cannot
// slip past, and gives it back unless the details were wrong.
func (s *Service) limitGuesses(ctx context.Context, attempt func() error, keys ...string) error {
	var err error
	var counted []string
	// Name the hour in the key, so a slow attempt is given back to the hour
	// that counted it.
	hour := time.Now().Unix() / 3600
	for _, key := range keys {
		key = fmt.Sprintf("%s:%d", key, hour)
		err = s.Quota(ctx, key, 10, time.Hour)
		// Any other error may mean nothing was counted. Giving that back would
		// let cancelled requests erase earlier wrong guesses.
		if err == nil || errors.Is(err, problem.Limited) {
			counted = append(counted, "auth:quota:"+s.mac(key))
		}
		if err != nil {
			break
		}
	}
	if err == nil {
		err = attempt()
	}
	if !errors.Is(err, problem.MatchFailed) {
		for _, key := range counted {
			if e := refund.Run(context.WithoutCancel(ctx), s.redis, []string{key}).Err(); e != nil {
				slog.Warn("Could not give back a match attempt", "type", fmt.Sprintf("%T", e))
			}
		}
	}
	return err
}

// Check the same enrollment conditions before sending mail and again at commit.
func (s *Service) checkRegistration(ctx context.Context, accepted bool, id, name string) error {
	if !accepted {
		return problem.Key("errors.agreements")
	}
	return s.LimitMatch(ctx, id, name, func() error {
		return s.accounts.Anonymous(ctx, func(t *accounts.Change) error {
			if err := registrationOpen(ctx, t); err != nil {
				return err
			}
			return roster.Match(ctx, t, id, name)
		})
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
	activate := func() error { return s.activate(ctx, in, hash, &sub) }
	// An invitation has its own count, so guesses by others cannot stop the
	// invited student from registering.
	if in.Invitation == "" {
		err = s.LimitMatch(ctx, in.StudentID, in.RealName, activate)
	} else {
		err = s.limitGuesses(ctx, activate, "match:invite:"+accounts.Digest(in.Invitation))
	}
	if err != nil {
		return "", err
	}
	return sub, nil
}

func (s *Service) activate(ctx context.Context, in Registration, hash string, sub *string) error {
	return s.accounts.Anonymous(ctx, func(t *accounts.Change) error {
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
				in.RealName = invite.RealName
			}
			if invite.StudentID != "" && in.StudentID != invite.StudentID {
				return problem.MatchFailed
			}
			if err = t.Q.ConsumeInvitation(ctx, token); err != nil {
				return err
			}
		} else if err := registrationOpen(ctx, t); err != nil {
			return err
		}
		id, err := create(ctx, t, in, identity, role, hash)
		if err != nil {
			return err
		}
		if err = t.AcceptAgreements(id); err != nil {
			return err
		}
		t.Actor, *sub = id, id
		if in.Invitation != "" {
			return t.Audit(id, "accept_invitation", "privilege")
		}
		return t.Audit(id, "register", "student_id")
	})
}

func create(ctx context.Context, t *accounts.Change, in Registration, identity, role, hash string) (string, error) {
	id, err := t.Q.CreateAccount(ctx, store.CreateAccountParams{Identity: identity, Privilege: role, Nickname: in.Nickname, Email: in.Email, PasswordHash: hash})
	if err != nil {
		return "", err
	}
	if identity == "student" {
		return id, roster.Bind(ctx, t, id, in.StudentID, in.RealName)
	}
	return id, t.Q.CreateStaffProfile(ctx, store.CreateStaffProfileParams{Sub: id, RealName: in.RealName})
}

func Bootstrap(ctx context.Context, directory *accounts.Directory, op string, in Registration) error {
	if op == "" || !accounts.ValidNickname(in.Nickname) || !accounts.ValidEmail(in.Email) || !accounts.ValidName(in.RealName) {
		return problem.Invalid
	}
	hash, err := passwordHash(in.Password)
	if err != nil {
		return err
	}
	return directory.Anonymous(ctx, func(t *accounts.Change) error {
		empty, err := t.Q.EmptyDirectory(ctx)
		if err != nil {
			return err
		}
		if !empty {
			return problem.Denied
		}
		t.Actor = "ops:" + op
		id, err := create(ctx, t, in, "staff", "dev", hash)
		if err != nil {
			return err
		}
		return t.Audit(id, "bootstrap", "privilege")
	})
}
