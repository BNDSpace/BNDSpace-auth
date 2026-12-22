package store

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// AccountView is the common projection for session, admin and UserInfo reads.
// Keep the agreement check and profile join in the same statement as the
// caller's filter so they see one snapshot. No caller supplies SQL.
type AccountView struct {
	Sub, Identity, Privilege, Status, RealName, Nickname, Email, StudentID, Division, RosterStatus string
	Grade                                                                                          int
	Verified, Agreed                                                                               bool
}

type Versions struct{ Privacy, Terms string }

const accountView = `SELECT a.sub::text, a.identity, a.privilege, a.status, coalesce(s.real_name,f.real_name,''), coalesce(a.nickname,''),
    coalesce(a.email,''), coalesce(s.student_id,''), coalesce(s.division,''), coalesce(s.roster_status,''), coalesce(s.grade,0),
    a.email_verified_at IS NOT NULL,
    (SELECT count(*)=3 FROM agreements WHERE account_id=a.sub AND
        (document,version) IN (('age14','1'),('privacy',$1::text),('terms',$2::text)))
FROM accounts a LEFT JOIN student_profiles s ON a.identity='student' AND a.sub=s.account_id
LEFT JOIN staff_profiles f ON a.identity='staff' AND a.sub=f.account_id
`

func (q *Queries) oneAccount(ctx context.Context, where string, args ...any) (AccountView, error) {
	rows, err := q.db.Query(ctx, accountView+where, args...)
	if err != nil {
		return AccountView{}, err
	}
	return pgx.CollectExactlyOneRow(rows, pgx.RowToStructByPos[AccountView])
}

func (q *Queries) AccountByID(ctx context.Context, v Versions, sub string) (AccountView, error) {
	return q.oneAccount(ctx, "WHERE a.sub=$3", v.Privacy, v.Terms, sub)
}

func (q *Queries) Session(ctx context.Context, v Versions, key string) (AccountView, error) {
	return q.oneAccount(ctx, `JOIN sessions t ON a.sub=t.account_id
    WHERE t.digest=$3 AND t.expires_at>now() AND a.status='normal'`, v.Privacy, v.Terms, key)
}

func (q *Queries) AuthorizedAccount(ctx context.Context, v Versions, sub, client, ref string, scopes []string) (AccountView, error) {
	return q.oneAccount(ctx, `JOIN app_grants g ON a.sub=g.account_id JOIN clients c ON c.id=g.client_id
    WHERE a.sub=$3 AND c.id=$4 AND c.enabled AND c.sync_state='ready' AND g.ref::text=$5 AND $6::text[] <@ c.scopes AND $6::text[] <@ g.scopes
    AND NOT EXISTS(SELECT FROM revocations r WHERE r.account_id=a.sub AND kind='consent' AND target=c.id)`,
		v.Privacy, v.Terms, sub, client, ref, scopes)
}

func (q *Queries) ListAccounts(ctx context.Context, v Versions, isDev bool, filter, after string) ([]AccountView, error) {
	rows, err := q.db.Query(ctx, accountView+`WHERE ($3::boolean OR a.privilege='user') AND a.status<>'deleted'
    AND ($4='' OR a.sub::text=$4 OR a.nickname ILIKE '%'||$4||'%' OR s.real_name=$4 OR f.real_name=$4 OR lower(a.email)=lower($4) OR s.student_id=$4)
    AND a.sub::text>$5 ORDER BY a.sub LIMIT $6`, v.Privacy, v.Terms, isDev, filter, after, PageSize+1)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[AccountView])
}
