package auth

import (
	"context"
	"errors"

	"bndspace-auth/internal/accounts"
	"bndspace-auth/internal/oauth/revocation"
	"bndspace-auth/internal/problem"
	"bndspace-auth/internal/store"

	"github.com/redis/go-redis/v9"
)

var failures = redis.NewScript(`
local now=tonumber(redis.call('TIME')[1])
redis.call('ZREMRANGEBYSCORE',KEYS[1],'-inf',now-3600)
if ARGV[1]~='' then
 redis.call('ZADD',KEYS[1],now,ARGV[1])
 redis.call('EXPIRE',KEYS[1],3600)
 if redis.call('ZCARD',KEYS[1])>=10 then redis.call('SET',KEYS[2],'1','EX',3600) end
end
return redis.call('EXISTS',KEYS[2])`)

func (s *Service) Login(ctx context.Context, login, password string) (string, error) {
	creds, err := s.db.LoginCredentials(ctx, login)
	sub, hash := creds.Sub, creds.Hash
	if errors.Is(err, store.ErrNotFound) {
		derive(password, make([]byte, 16))
		return "", problem.BadLogin
	}
	if err != nil {
		return "", err
	}
	keys := []string{"auth:fail:" + sub, "auth:lock:" + sub}
	locked, err := failures.Run(ctx, s.redis, keys, "").Int()
	if err != nil {
		return "", err
	}
	if locked > 0 {
		return "", problem.BadLogin
	}
	if !matches(hash, password) {
		if err := failures.Run(ctx, s.redis, keys, accounts.Random()).Err(); err != nil {
			return "", err
		}
		return "", problem.BadLogin
	}
	raw := accounts.Random()
	err = s.accounts.Anonymous(ctx, func(t *accounts.Change) error {
		ok, err := t.Q.PasswordCurrent(ctx, store.PasswordCurrentParams{Sub: sub, Hash: hash})
		if err != nil {
			return err
		}
		if !ok {
			return problem.BadLogin
		}
		if err = t.Q.StartSession(ctx, store.StartSessionParams{Digest: accounts.Digest(raw), Sub: sub, Ttl: int64(s.ttl.Seconds())}); err != nil {
			return err
		}
		if err = t.Q.QueueOldSessions(ctx, sub); err != nil {
			return err
		}
		return t.Q.RemoveOldSessions(ctx, sub)
	})
	if err != nil {
		return "", err
	}
	s.redis.Del(ctx, keys...)
	return raw, nil
}

func (s *Service) Logout(ctx context.Context, key string, all bool) error {
	err := s.accounts.Write(ctx, key, func(t *accounts.Change) error {
		if all {
			if err := revocation.Invalidate(ctx, t, t.Actor, revocation.Policy{}); err != nil {
				return err
			}
			return t.Audit(t.Actor, "logout.all", "")
		}
		if err := t.Q.QueueSession(ctx, store.QueueSessionParams{Sub: t.Actor, Digest: key}); err != nil {
			return err
		}
		return t.Q.EndSession(ctx, key)
	})
	if err == nil {
		s.revocations.Drain(ctx)
	}
	return err
}
