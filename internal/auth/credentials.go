package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/mail"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"bndspace-auth/internal/i18n"
	altcha "github.com/altcha-org/altcha-lib-go"
	"github.com/jackc/pgx/v5"
	"github.com/redis/go-redis/v9"
	"golang.org/x/crypto/argon2"
)

func random() string { return rand.Text() + rand.Text() }

func digest(raw string) string { v := sha256.Sum256([]byte(raw)); return hex.EncodeToString(v[:]) }

func (s *Service) mac(raw string) string {
	m := hmac.New(sha256.New, []byte(s.Secret))
	m.Write([]byte(raw))
	return hex.EncodeToString(m.Sum(nil))
}

var nickPattern = regexp.MustCompile(`^[\p{Han}a-zA-Z0-9_-]{3,32}$`)

func validNick(n string) bool {
	return nickPattern.MatchString(n) && !studentNumber.MatchString(n) && !slices.Contains([]string{"admin", "root", "dev", "system", "bndspace"}, strings.ToLower(n))
}

func validName(n string) bool {
	return strings.TrimSpace(n) != "" && utf8.RuneCountInString(n) <= 100 && !strings.ContainsAny(n, "\r\n\x00")
}

func emailOK(v string) bool {
	a, err := mail.ParseAddress(v)
	return len(v) <= 254 && err == nil && a.Address == v && !strings.ContainsAny(v, "\r\n")
}

const phc = "$argon2id$v=19$m=65536,t=3,p=2$"

var work = make(chan struct{}, 4)

func derive(p string, salt []byte) []byte {
	work <- struct{}{}
	defer func() { <-work }()
	return argon2.IDKey([]byte(p), salt, 3, 65536, 2, 32)
}

func passwordHash(p string) (string, error) {
	if n := utf8.RuneCountInString(p); n < 8 || n > 128 || !utf8.ValidString(p) {
		return "", problem("errors.password")
	}
	salt := make([]byte, 16)
	rand.Read(salt)
	return phc + base64.RawStdEncoding.EncodeToString(salt) + "$" + base64.RawStdEncoding.EncodeToString(derive(p, salt)), nil
}

func matches(encoded, p string) bool {
	rest, ok := strings.CutPrefix(encoded, phc)
	if !ok || len(p) > 512 {
		return false
	}
	a, b, ok := strings.Cut(rest, "$")
	if !ok {
		return false
	}
	salt, err := base64.RawStdEncoding.Strict().DecodeString(a)
	if err != nil || len(salt) != 16 {
		return false
	}
	hash, err := base64.RawStdEncoding.Strict().DecodeString(b)
	if err != nil || len(hash) != 32 {
		return false
	}
	return subtle.ConstantTimeCompare(derive(p, salt), hash) == 1
}

var countScript = redis.NewScript(`local n=redis.call('INCR',KEYS[1]); if n==1 then redis.call('EXPIRE',KEYS[1],ARGV[1]) end; return n`)

func (s *Service) quota(ctx context.Context, key string, n int, ttl time.Duration) error {
	v, err := countScript.Run(ctx, s.Redis, []string{"auth:quota:" + s.mac(key)}, int(ttl.Seconds())).Int()
	if err != nil {
		return err
	}
	if v > n {
		return limited
	}
	return nil
}

func (s *Service) challenge() (altcha.Challenge, error) {
	exp := time.Now().Add(5 * time.Minute)
	return altcha.CreateChallenge(altcha.ChallengeOptions{MaxNumber: 50000, Expires: &exp, HMACKey: s.Secret})
}

func (s *Service) proof(ctx context.Context, raw string) error {
	var p altcha.Payload
	if len(raw) > 2048 || json.Unmarshal([]byte(raw), &p) != nil || p.Algorithm != "SHA-256" || p.Number < 0 || p.Number > 50000 {
		return expired
	}
	ok, err := altcha.VerifySolutionSafe(p, s.Secret, true)
	if err != nil || !ok {
		return expired
	}
	fresh, err := s.Redis.SetNX(ctx, "auth:proof:"+p.Signature, "1", 6*time.Minute).Result()
	if err != nil || !fresh {
		return expired
	}
	return nil
}

func (s *Service) SendCode(ctx context.Context, purpose, to string) error {
	if !emailOK(to) {
		return invalid
	}
	to = strings.ToLower(to)
	if err := s.quota(ctx, "resend:"+to, 1, time.Minute); err != nil {
		return err
	}
	if err := s.quota(ctx, "daily:"+to, 12, 24*time.Hour); err != nil {
		return err
	}
	if strings.HasPrefix(purpose, "email:") {
		if err := s.quota(ctx, purpose, 12, 24*time.Hour); err != nil {
			return err
		}
	} else if purpose == "recover" {
		var sub, hash string
		err := s.DB.QueryRow(ctx, "SELECT sub::text,password_hash FROM accounts WHERE lower(email)=lower($1) AND email_verified_at IS NOT NULL AND status='normal'", to).Scan(&sub, &hash)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		purpose += ":" + sub
		if err = s.quota(ctx, purpose, 12, 24*time.Hour); err != nil {
			return err
		}
		// A subsequent password change also invalidates outstanding recovery codes.
		purpose += ":" + s.mac(hash)
	} else if purpose != "register" {
		return invalid
	}
	n, err := rand.Int(rand.Reader, big.NewInt(1000000))
	if err != nil {
		return err
	}
	code := fmt.Sprintf("%06d", n)
	k := "auth:code:" + s.mac(purpose+":"+to)
	_, err = s.Redis.TxPipelined(ctx, func(p redis.Pipeliner) error {
		p.HSet(ctx, k, "code", s.mac(k+code), "tries", 0)
		p.Expire(ctx, k, 15*time.Minute)
		return nil
	})
	if err != nil {
		return err
	}
	return s.Send(to, i18n.From(ctx).Text("mail.code", code))
}

var consume = redis.NewScript(`
local expected=redis.call('HGET',KEYS[1],'code')
if not expected then return 0 end
if expected==ARGV[1] then redis.call('DEL',KEYS[1]); return 1 end
if redis.call('HINCRBY',KEYS[1],'tries',1)>=5 then redis.call('DEL',KEYS[1]) end
return 0`)

func (s *Service) verifyCode(ctx context.Context, purpose, to, code string) error {
	k := "auth:code:" + s.mac(purpose+":"+strings.ToLower(to))
	ok, err := consume.Run(ctx, s.Redis, []string{k}, s.mac(k+code)).Int()
	if err != nil {
		return err
	}
	if ok != 1 {
		return expired
	}
	return nil
}

var failures = redis.NewScript(`
local now=tonumber(redis.call('TIME')[1])
redis.call('ZREMRANGEBYSCORE',KEYS[1],'-inf',now-3600)
if ARGV[1]~='' then
 redis.call('ZADD',KEYS[1],now,ARGV[1])
 redis.call('EXPIRE',KEYS[1],3600)
 if redis.call('ZCARD',KEYS[1])>=10 then redis.call('SET',KEYS[2],'1','EX',3600) end
end
return redis.call('EXISTS',KEYS[2])`)

const badLogin problem = "errors.login"

func (s *Service) Login(ctx context.Context, login, password string) (string, error) {
	var sub, hash string
	err := s.DB.QueryRow(ctx, `SELECT sub::text,password_hash FROM accounts WHERE status='normal' AND
 (lower(nickname)=lower($1) OR (lower(email)=lower($1) AND email_verified_at IS NOT NULL))`, login).Scan(&sub, &hash)
	if errors.Is(err, pgx.ErrNoRows) {
		derive(password, make([]byte, 16))
		return "", badLogin
	}
	if err != nil {
		return "", err
	}
	keys := []string{"auth:fail:" + sub, "auth:lock:" + sub}
	locked, err := failures.Run(ctx, s.Redis, keys, "").Int()
	if err != nil {
		return "", err
	}
	if locked > 0 {
		return "", badLogin
	}
	if !matches(hash, password) {
		if err := failures.Run(ctx, s.Redis, keys, random()).Err(); err != nil {
			return "", err
		}
		return "", badLogin
	}
	raw := random()
	err = s.write(ctx, "", func(t *change) error {
		var ok bool
		if err := t.row("SELECT EXISTS(SELECT FROM accounts WHERE sub=$1 AND password_hash=$2 AND status='normal')", sub, hash).Scan(&ok); err != nil {
			return err
		}
		if !ok {
			return badLogin
		}
		if err := t.exec(`INSERT INTO sessions(digest,account_id,expires_at) VALUES ($1,$2,now()+$3::bigint*interval '1 second')`, digest(raw), sub, int64(s.TTL.Seconds())); err != nil {
			return err
		}
		if err := t.exec(`INSERT INTO revocations(account_id,kind,target)
    SELECT $1,'session',sid FROM login_sessions WHERE session_digest IN
    (SELECT digest FROM sessions WHERE account_id=$1 ORDER BY created_at DESC OFFSET 10) ON CONFLICT DO NOTHING`, sub); err != nil {
			return err
		}
		return t.exec(`DELETE FROM sessions WHERE digest IN
   (SELECT digest FROM sessions WHERE account_id=$1 ORDER BY created_at DESC OFFSET 10)`, sub)
	})
	if err != nil {
		return "", err
	}
	s.Redis.Del(ctx, keys...)
	return raw, nil
}

func (s *Service) Update(ctx context.Context, key, kind, old, value, code string) error {
	var hash, sub string
	err := s.DB.QueryRow(ctx, `SELECT a.password_hash,a.sub::text FROM accounts a JOIN sessions t ON t.account_id=a.sub
 WHERE t.digest=$1 AND t.expires_at>now() AND a.status='normal'`, key).Scan(&hash, &sub)
	if err != nil {
		return err
	}
	if err = s.quota(ctx, "edit:"+sub, 15, time.Hour); err != nil {
		return err
	}
	if !matches(hash, old) {
		return badLogin
	}
	switch kind {
	case "nickname":
		if !validNick(value) {
			return invalid
		}
	case "email":
		if !emailOK(value) {
			return invalid
		}
		if err = s.verifyCode(ctx, "email:"+sub, value, code); err != nil {
			return err
		}
	case "password":
		if value, err = passwordHash(value); err != nil {
			return err
		}
	default:
		return invalid
	}
	err = s.write(ctx, key, func(t *change) error {
		if !t.user.Agreed {
			return denied
		}
		var same bool
		if err := t.row("SELECT password_hash=$1 FROM accounts WHERE sub=$2", hash, sub).Scan(&same); err != nil {
			return err
		}
		if !same {
			return expired
		}
		var err error
		switch kind {
		case "nickname":
			err = t.exec("UPDATE accounts SET nickname=$1 WHERE sub=$2", value, sub)
		case "email":
			err = t.exec("UPDATE accounts SET email=$1,email_verified_at=now() WHERE sub=$2", value, sub)
		case "password":
			return t.newPassword(sub, key, value, "password.change")
		}
		if err != nil {
			return err
		}
		return t.audit(sub, "update", "", kind)
	})
	if err == nil && kind == "password" {
		s.Drain(ctx)
	}
	return err
}

func (t *change) newPassword(id, keep, hash, action string) error {
	if err := t.exec("UPDATE accounts SET password_hash=$1 WHERE sub=$2", hash, id); err != nil {
		return err
	}
	if err := t.exec("DELETE FROM password_resets WHERE account_id=$1", id); err != nil {
		return err
	}
	if err := t.revokeAll(id, keep, false, false); err != nil {
		return err
	}
	return t.audit(id, action, "")
}

func (s *Service) Reset(ctx context.Context, token, email, code, password string) error {
	hash, err := passwordHash(password)
	if err != nil {
		return err
	}
	err = s.write(ctx, "", func(t *change) error {
		var id string
		if token != "" {
			var issuer string
			if err := t.row(`SELECT account_id::text,issuer::text FROM password_resets WHERE digest=$1 AND expires_at>now()`, digest(token)).Scan(&id, &issuer); err != nil {
				return expired
			}
			a, err := account(t.row(accountQuery+"WHERE a.sub=$1", issuer))
			if err != nil {
				return err
			}
			b, err := account(t.row(accountQuery+"WHERE a.sub=$1", id))
			if err != nil || b.Status != "normal" || !a.manages(b) {
				return denied
			}
		} else {
			var currentHash string
			if err := t.row("SELECT sub::text,password_hash FROM accounts WHERE lower(email)=lower($1) AND email_verified_at IS NOT NULL AND status='normal'", email).Scan(&id, &currentHash); err != nil {
				return expired
			}
			if err := s.verifyCode(ctx, "recover:"+id+":"+s.mac(currentHash), email, code); err != nil {
				return err
			}
		}
		t.actor = id
		return t.newPassword(id, "", hash, "password.reset")
	})
	if err == nil {
		s.Drain(ctx)
	}
	return err
}
