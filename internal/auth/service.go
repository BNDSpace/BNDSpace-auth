package auth

import (
	"context"
	"errors"
	"time"

	"bndspace-auth/internal/store"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
)

type Service struct {
	DB             *pgxpool.Pool
	Redis          *redis.Client
	Secret, Origin string
	Hydra          Hydra
	Send           func(to, body string) error
	TTL            time.Duration
}

type problem string

func (p problem) Error() string { return string(p) }

const (
	denied      problem = "errors.denied"
	invalid     problem = "errors.invalid"
	expired     problem = "errors.expired"
	lastDev     problem = "errors.lastDev"
	matchFailed problem = "errors.match"
	stale       problem = "errors.stale"
	limited     problem = "errors.limited"
)

type Account struct {
	Sub, Identity, Role, Status, Name, Nick, Email, StudentID, Division, Enrollment string
	Grade                                                                           int
	Verified, Agreed                                                                bool
}

func (a Account) eligible() bool {
	return a.Status == "normal" && a.Agreed && (a.Identity == "staff" || a.StudentID != "")
}

func (a Account) manager() bool { return a.eligible() && (a.Role == "admin" || a.Role == "dev") }

func (a Account) manages(b Account) bool { return a.manager() && (a.Role == "dev" || b.Role == "user") }

const (
	privacyVersion = "draft-1"
	termsVersion   = "draft-1"
)
const accountQuery = `SELECT a.sub::text,a.identity,a.privilege,a.status,coalesce(a.username,''),coalesce(a.nickname,''),
coalesce(a.email,''),coalesce(s.student_id,''),coalesce(s.division,''),coalesce(s.roster_status,''),coalesce(s.grade,0),
a.email_verified_at IS NOT NULL,
(SELECT count(*)=3 FROM agreements WHERE account_id=a.sub AND
(document,version) IN (('age14','1'),('privacy','` + privacyVersion + `'),('terms','` + termsVersion + `')))
FROM accounts a LEFT JOIN student_profiles s ON a.sub=s.account_id `

func account(row pgx.Row) (a Account, err error) {
	err = row.Scan(&a.Sub, &a.Identity, &a.Role, &a.Status, &a.Name, &a.Nick, &a.Email, &a.StudentID, &a.Division, &a.Enrollment, &a.Grade, &a.Verified, &a.Agreed)
	return
}

func session(ctx context.Context, db store.DBTX, key string) (Account, error) {
	return account(db.QueryRow(ctx, accountQuery+`JOIN sessions t ON a.sub=t.account_id
 WHERE t.digest=$1 AND t.expires_at>now() AND a.status='normal'`, key))
}

type change struct {
	pgx.Tx
	ctx   context.Context
	actor string
	user  Account
}

func (t *change) exec(sql string, args ...any) error {
	_, err := t.Exec(t.ctx, sql, args...)
	return err
}

func (t *change) row(sql string, args ...any) pgx.Row { return t.QueryRow(t.ctx, sql, args...) }

func (t *change) audit(target, action, reason string, fields ...string) error {
	if len(reason) > 512 {
		return invalid
	}
	return store.New(t.Tx).WriteAudit(t.ctx, store.WriteAuditParams{Actor: t.actor, Target: target, Action: action, Reason: reason, Fields: append([]string{}, fields...)})
}

// Serialize eligibility changes, roster commits and grant issuance across web and CLI
// processes. The transaction uses READ COMMITTED so reads after waiting see the winner.
func (s *Service) write(ctx context.Context, key string, fn func(*change) error) error {
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())
	t := &change{Tx: tx, ctx: ctx, actor: "self"}
	if err = t.exec("SELECT pg_advisory_xact_lock(741523)"); err != nil {
		return err
	}
	if key != "" {
		if t.user, err = session(ctx, tx, key); err != nil {
			return err
		}
		t.actor = t.user.Sub
	}
	if err = fn(t); err != nil {
		return err
	}
	if err = tx.Commit(ctx); err != nil {
		return err
	}
	return nil
}

func (s *Service) manage(ctx context.Context, key string, fn func(*change) error) error {
	if key == "" {
		return denied
	}
	return s.write(ctx, key, func(t *change) error {
		if !t.user.manager() {
			return denied
		}
		return fn(t)
	})
}

func (t *change) agreements(sub string) error {
	return t.exec(`INSERT INTO agreements(account_id,document,version)
 VALUES ($1,'age14','1'),($1,'privacy',$2),($1,'terms',$3) ON CONFLICT DO NOTHING`, sub, privacyVersion, termsVersion)
}

func (t *change) bound(id, name string) (Entry, error) {
	var e Entry
	err := t.row(`SELECT student_id,name,grade_label,grade,division,roster_status FROM roster_entries
 WHERE student_id=$1 AND name=$2 AND roster_status='current'
 AND NOT EXISTS(SELECT FROM student_profiles WHERE student_id=$1)`, id, name).Scan(&e.StudentID, &e.Name, &e.Label, &e.Grade, &e.Division, &e.Status)
	if errors.Is(err, pgx.ErrNoRows) {
		return e, matchFailed
	}
	return e, err
}

func (t *change) bind(sub string, e Entry) error {
	if err := t.exec("UPDATE accounts SET username=$1 WHERE sub=$2", e.Name, sub); err != nil {
		return err
	}
	return t.exec(`INSERT INTO student_profiles(account_id,student_id,grade,division,grade_label,roster_status)
 VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT(account_id) DO UPDATE SET student_id=$2,grade=$3,division=$4,
 grade_label=$5,roster_status=$6,updated_at=now()`, sub, e.StudentID, e.Grade, e.Division, e.Label, e.Status)
}

func (s *Service) Rebind(ctx context.Context, key, id, name string) error {
	return s.write(ctx, key, func(t *change) error {
		a := t.user
		if a.Identity != "student" || a.StudentID != "" || !a.Agreed {
			return denied
		}
		entry, err := t.bound(id, name)
		if err != nil {
			return err
		}
		if err = t.bind(a.Sub, entry); err != nil {
			return err
		}
		return t.audit(a.Sub, "bind", "", "student_id", "username", "grade")
	})
}

func (t *change) registrationOpen() error {
	mode, err := store.New(t.Tx).GetRegistration(t.ctx)
	if err != nil {
		return err
	}
	if mode != "open" {
		return problem("errors.registration")
	}
	return nil
}

type Registration struct {
	Nick, Email, Password, Name, StudentID, Code, Invitation string
	Accepted                                                 bool
}

func (s *Service) Register(ctx context.Context, in Registration) (string, error) {
	if !in.Accepted || !validNick(in.Nick) {
		return "", invalid
	}
	if in.Invitation == "" {
		if !emailOK(in.Email) {
			return "", invalid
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
	err = s.write(ctx, "", func(t *change) error {
		identity, role := "student", "user"
		if in.Invitation != "" {
			var name, inviter string
			err := t.row(`SELECT email,identity,privilege,coalesce(username,''),coalesce(inviter::text,'') FROM invitations
   WHERE digest=$1 AND used_at IS NULL AND cancelled_at IS NULL AND expires_at>now() FOR UPDATE`, digest(in.Invitation)).Scan(&in.Email, &identity, &role, &name, &inviter)
			if err != nil {
				return expired
			}
			if inviter != "" {
				a, err := account(t.row(accountQuery+"WHERE a.sub=$1", inviter))
				if err != nil || !a.manager() || (role != "user" && a.Role != "dev") {
					return denied
				}
			}
			if identity == "staff" {
				in.Name = name
			}
			if err = t.exec("UPDATE invitations SET used_at=now(),email=NULL,username=NULL WHERE digest=$1", digest(in.Invitation)); err != nil {
				return err
			}
		} else {
			if err := t.registrationOpen(); err != nil {
				return err
			}
		}
		var e Entry
		if identity == "student" {
			var err error
			e, err = t.bound(in.StudentID, in.Name)
			if err != nil {
				return err
			}
		}
		var err error
		sub, err = t.create(in, identity, role, hash, e)
		if err != nil {
			return err
		}
		if err = t.agreements(sub); err != nil {
			return err
		}
		t.actor = sub
		if in.Invitation != "" {
			return t.audit(sub, "accept_invitation", "", "privilege")
		}
		return t.audit(sub, "register", "", "student_id")
	})
	return sub, err
}

func (t *change) create(in Registration, identity, role, hash string, e Entry) (string, error) {
	var id string
	err := t.row(`INSERT INTO accounts(identity,privilege,username,nickname,email,email_verified_at,password_hash)
 VALUES ($1,$2,$3,$4,$5,now(),$6) RETURNING sub::text`, identity, role, in.Name, in.Nick, in.Email, hash).Scan(&id)
	if err != nil {
		return "", err
	}
	if identity == "student" {
		return id, t.bind(id, e)
	}
	return id, t.exec("INSERT INTO staff_profiles VALUES ($1)", id)
}

func (s *Service) Bootstrap(ctx context.Context, op string, in Registration) error {
	if op == "" || !validNick(in.Nick) || !emailOK(in.Email) || !validName(in.Name) {
		return invalid
	}
	hash, err := passwordHash(in.Password)
	if err != nil {
		return err
	}
	return s.write(ctx, "", func(t *change) error {
		var empty bool
		if err := t.row("SELECT NOT EXISTS(SELECT FROM accounts)").Scan(&empty); err != nil {
			return err
		}
		if !empty {
			return denied
		}
		t.actor = "ops:" + op
		id, err := t.create(in, "staff", "dev", hash, Entry{})
		if err != nil {
			return err
		}
		return t.audit(id, "bootstrap", "initial setup", "privilege")
	})
}
