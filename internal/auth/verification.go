package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"strings"
	"time"

	"bndspace-auth/internal/accounts"
	"bndspace-auth/internal/i18n"
	"bndspace-auth/internal/problem"
	"bndspace-auth/internal/store"

	altcha "github.com/altcha-org/altcha-lib-go"
	"github.com/redis/go-redis/v9"
)

func (s *Service) CSRF(raw, key string) string { return s.mac("csrf:" + raw + ":" + key) }

func (s *Service) mac(raw string) string {
	m := hmac.New(sha256.New, []byte(s.secret))
	m.Write([]byte(raw))
	return hex.EncodeToString(m.Sum(nil))
}

// GlobalLimit bounds requests per minute across every visitor and application.
const GlobalLimit = 12000

// The expiry time identifies a window. A key that expired and was created again
// has a later one.
var countScript = redis.NewScript(`local n=redis.call('INCR',KEYS[1]); if n==1 then redis.call('EXPIRE',KEYS[1],ARGV[1]) end; return {n,redis.call('PEXPIRETIME',KEYS[1])}`)

func (s *Service) Quota(ctx context.Context, key string, n int, ttl time.Duration) error {
	_, err := s.Charge(ctx, key, n, ttl)
	return err
}

var refundScript = redis.NewScript(`if redis.call('PEXPIRETIME',KEYS[1])==tonumber(ARGV[1]) then redis.call('DECR',KEYS[1]) end return 0`)

// Charge counts one use like Quota and returns a function that gives it back.
// The refund does nothing once the window it was charged to has ended. A failed
// refund only makes the limit stricter until then, so it is logged and not returned.
func (s *Service) Charge(ctx context.Context, key string, n int, ttl time.Duration) (refund func(), err error) {
	keys := []string{"auth:quota:" + s.mac(key)}
	v, err := countScript.Run(ctx, s.redis, keys, int(ttl.Seconds())).Int64Slice()
	if err != nil {
		return nil, err
	}
	if v[0] > int64(n) {
		return nil, problem.Limited
	}
	return func() {
		if err := refundScript.Run(context.WithoutCancel(ctx), s.redis, keys, v[1]).Err(); err != nil {
			slog.Warn("Could not refund a quota", "type", fmt.Sprintf("%T", err))
		}
	}, nil
}

func (s *Service) Challenge() (altcha.Challenge, error) {
	exp := time.Now().Add(5 * time.Minute)
	return altcha.CreateChallenge(altcha.ChallengeOptions{MaxNumber: 50000, Expires: &exp, HMACKey: s.secret})
}

func (s *Service) Proof(ctx context.Context, raw string) error {
	var p altcha.Payload
	if len(raw) > 2048 || json.Unmarshal([]byte(raw), &p) != nil || p.Algorithm != "SHA-256" || p.Number < 0 || p.Number > 50000 {
		return problem.Expired
	}
	ok, err := altcha.VerifySolutionSafe(p, s.secret, true)
	if err != nil || !ok {
		return problem.Expired
	}
	fresh, err := s.redis.SetNX(ctx, "auth:proof:"+p.Signature, "1", 6*time.Minute).Result()
	if err != nil || !fresh {
		return problem.Expired
	}
	return nil
}

type CodeRequest struct {
	Purpose, Email, StudentID, RealName string
	Accepted                            bool
}

// SendCode binds the code to its purpose and the current account where needed.
// Callers never construct Redis keys or provide a subject identifier.
func (s *Service) SendCode(ctx context.Context, key string, in CodeRequest) error {
	purpose, to := in.Purpose, in.Email
	switch purpose {
	case "email":
		a, err := s.accounts.Session(ctx, key)
		if err != nil || !a.Agreed {
			return problem.Denied
		}
		purpose += ":" + a.Sub
	case "register":
		if err := s.checkRegistration(ctx, in.Accepted, in.StudentID, in.RealName); err != nil {
			return err
		}
	case "recover":
	default:
		return problem.Invalid
	}
	if !accounts.ValidEmail(to) {
		return problem.Invalid
	}
	to = strings.ToLower(to)
	if err := s.Quota(ctx, "resend:"+to, 1, time.Minute); err != nil {
		return err
	}
	if err := s.Quota(ctx, "daily:"+to, 12, 24*time.Hour); err != nil {
		return err
	}
	if in.Purpose == "email" {
		if err := s.Quota(ctx, purpose, 12, 24*time.Hour); err != nil {
			return err
		}
	} else if purpose == "recover" {
		// Look up and mail in the background. Waiting for either would tell an
		// anonymous caller whether the address has an account.
		// ponytail: a restart drops mail in flight, and the user asks again.
		background, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		go func() {
			defer cancel()
			if err := s.sendRecovery(background, to); err != nil {
				slog.Warn("Recovery mail failed", "type", fmt.Sprintf("%T", err))
			}
		}()
		return nil
	}
	return s.mailCode(ctx, purpose, to)
}

func (s *Service) sendRecovery(ctx context.Context, to string) error {
	creds, err := s.db.RecoveryCredentials(ctx, to)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	purpose := "recover:" + creds.Sub
	if err = s.Quota(ctx, purpose, 12, 24*time.Hour); err != nil {
		return err
	}
	// A subsequent password change also invalidates outstanding recovery codes.
	return s.mailCode(ctx, purpose+":"+s.mac(creds.Hash), to)
}

func (s *Service) mailCode(ctx context.Context, purpose, to string) error {
	n, err := rand.Int(rand.Reader, big.NewInt(1000000))
	if err != nil {
		return err
	}
	code := fmt.Sprintf("%06d", n)
	k := "auth:code:" + s.mac(purpose+":"+to)
	_, err = s.redis.TxPipelined(ctx, func(p redis.Pipeliner) error {
		p.HSet(ctx, k, "code", s.mac(k+code), "tries", 0)
		p.Expire(ctx, k, 15*time.Minute)
		return nil
	})
	if err != nil {
		return err
	}
	return s.send(to, i18n.From(ctx).Text("mail.code", code))
}

var consume = redis.NewScript(`
local expected=redis.call('HGET',KEYS[1],'code')
if not expected then return 0 end
if expected==ARGV[1] then redis.call('DEL',KEYS[1]); return 1 end
if redis.call('HINCRBY',KEYS[1],'tries',1)>=5 then redis.call('DEL',KEYS[1]) end
return 0`)

func (s *Service) verifyCode(ctx context.Context, purpose, to, code string) error {
	k := "auth:code:" + s.mac(purpose+":"+strings.ToLower(to))
	ok, err := consume.Run(ctx, s.redis, []string{k}, s.mac(k+code)).Int()
	if err != nil {
		return err
	}
	if ok != 1 {
		return problem.Expired
	}
	return nil
}
