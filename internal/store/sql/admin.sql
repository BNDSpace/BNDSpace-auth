-- name: UsableDevs :one
SELECT count(*) FROM accounts a LEFT JOIN student_profiles s ON a.sub=s.account_id
WHERE a.status='normal' AND a.privilege='dev' AND (a.identity='staff' OR s.student_id IS NOT NULL);

-- name: GetRegistration :one
SELECT value FROM settings WHERE key='registration';

-- name: GetAudit :many
SELECT id, actor, target, action, fields, result, created_at,
       audit_ref(actor)::text AS actor_ref, audit_ref(target)::text AS target_ref
FROM audit_log
WHERE (sqlc.arg(filter)::text='' OR actor=sqlc.arg(filter)
 OR target=sqlc.arg(filter) OR action=sqlc.arg(filter)
 OR (sqlc.arg(filter)::text LIKE '#%' AND sqlc.arg(filter) IN (audit_ref(actor), audit_ref(target))))
 AND id<sqlc.arg(before_id)
ORDER BY id DESC LIMIT sqlc.arg(page_size)::int;

-- name: WriteAudit :exec
INSERT INTO audit_log(actor,target,action,fields,result) VALUES ($1,$2,$3,$4,$5);

-- name: SetRegistration :exec
UPDATE settings SET value = $1 WHERE key = 'registration';
