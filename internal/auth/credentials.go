package auth

import (
	"context"
	"time"

	"bndspace-auth/internal/accounts"
	"bndspace-auth/internal/oauth/revocation"
	"bndspace-auth/internal/problem"
	"bndspace-auth/internal/store"
)

func (s *Service) Update(ctx context.Context, key, kind, old, value, code string) error {
	creds, err := s.db.SessionCredentials(ctx, key)
	if err != nil {
		return err
	}
	sub, hash := creds.Sub, creds.Hash
	if err = s.Quota(ctx, "edit:"+sub, 15, time.Hour); err != nil {
		return err
	}
	if !matches(hash, old) {
		return problem.BadLogin
	}
	switch kind {
	case "nickname":
		if !accounts.ValidNickname(value) {
			return problem.Invalid
		}
	case "email":
		if !accounts.ValidEmail(value) {
			return problem.Invalid
		}
		if err = s.verifyCode(ctx, "email:"+sub, value, code); err != nil {
			return err
		}
	case "password":
		if value, err = passwordHash(value); err != nil {
			return err
		}
	default:
		return problem.Invalid
	}
	err = s.accounts.Write(ctx, key, func(t *accounts.Change) error {
		if !t.User.Agreed {
			return problem.Denied
		}

		same, err := t.Q.PasswordCurrent(ctx, store.PasswordCurrentParams{Sub: sub, Hash: hash})
		if err != nil {
			return err
		}
		if !same {
			return problem.Expired
		}
		switch kind {
		case "nickname":
			err = t.Q.SetNickname(ctx, store.SetNicknameParams{Sub: sub, Nickname: value})
		case "email":
			err = t.Q.SetEmail(ctx, store.SetEmailParams{Sub: sub, Email: value})
		case "password":
			return newPassword(ctx, t, sub, key, value, "password.change")
		}
		if err != nil {
			return err
		}
		return t.Audit(sub, "update", kind)
	})
	if err == nil && kind == "password" {
		s.revocations.Drain(ctx)
	}
	return err
}

func newPassword(ctx context.Context, t *accounts.Change, id, keep, hash, action string) error {
	if err := t.Q.SetPassword(ctx, store.SetPasswordParams{Sub: id, PasswordHash: hash}); err != nil {
		return err
	}
	if err := t.Q.ClearResets(ctx, store.ClearResetsParams{Sub: id}); err != nil {
		return err
	}
	if err := revocation.Invalidate(ctx, t, id, revocation.Policy{KeepSession: keep}); err != nil {
		return err
	}
	return t.Audit(id, action)
}

func (s *Service) Reset(ctx context.Context, token, email, code, password string) error {
	hash, err := passwordHash(password)
	if err != nil {
		return err
	}
	err = s.accounts.Anonymous(ctx, func(t *accounts.Change) error {
		var id string
		if token != "" {
			reset, err := t.Q.ResetIssuer(ctx, accounts.Digest(token))
			if err != nil {
				return problem.Expired
			}
			id = reset.AccountID
			issuer, err := t.Lookup(reset.Issuer)
			if err != nil {
				return err
			}
			target, err := t.Lookup(id)
			if err != nil || target.Status != "normal" || !issuer.Manages(target) {
				return problem.Denied
			}
		} else {
			creds, err := t.Q.RecoveryCredentials(ctx, email)
			if err != nil {
				// Do the same work as for a wrong code, so the time taken
				// does not show whether the address has an account.
				_ = s.verifyCode(ctx, "recover:none:"+s.mac(email), email, code)
				return problem.Expired
			}
			id = creds.Sub
			if err := s.verifyCode(ctx, "recover:"+id+":"+s.mac(creds.Hash), email, code); err != nil {
				return err
			}
		}
		t.Actor = id
		return newPassword(ctx, t, id, "", hash, "password.reset")
	})
	if err == nil {
		s.revocations.Drain(ctx)
	}
	return err
}
