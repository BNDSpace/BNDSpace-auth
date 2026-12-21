-- name: LoginCredentials :one
SELECT sub::text, password_hash::text AS hash FROM accounts
WHERE status = 'normal' AND (lower(nickname) = lower(sqlc.arg(login)::text)
    OR (lower(email) = lower(sqlc.arg(login)::text) AND email_verified_at IS NOT NULL));

-- name: RecoveryCredentials :one
SELECT sub::text, password_hash::text AS hash FROM accounts
WHERE lower(email) = lower(sqlc.arg(email)::text) AND email_verified_at IS NOT NULL AND status = 'normal';

-- name: SessionCredentials :one
SELECT a.sub::text AS sub, a.password_hash::text AS hash FROM accounts a JOIN sessions t ON t.account_id = a.sub
WHERE t.digest = $1 AND t.expires_at > now() AND a.status = 'normal';

-- name: PasswordCurrent :one
SELECT EXISTS (SELECT FROM accounts WHERE sub = sqlc.arg(sub)::text::uuid AND password_hash = sqlc.arg(hash)::text AND status = 'normal');

-- name: ResetIssuer :one
SELECT account_id::text, issuer::text FROM password_resets WHERE digest = $1 AND expires_at > now();

-- name: IssueReset :exec
INSERT INTO password_resets(digest, account_id, issuer) VALUES (sqlc.arg(digest), sqlc.arg(sub)::text::uuid, sqlc.arg(issuer)::text::uuid);

-- name: ClearResets :exec
DELETE FROM password_resets WHERE account_id = sqlc.arg(sub)::text::uuid OR (sqlc.arg(include_issued)::boolean AND issuer = sqlc.arg(sub)::text::uuid);

-- name: StartSession :exec
INSERT INTO sessions(digest, account_id, expires_at)
VALUES (sqlc.arg(digest), sqlc.arg(sub)::text::uuid, now() + sqlc.arg(ttl)::bigint * interval '1 second');

-- name: ListSessions :many
SELECT digest = sqlc.arg(digest) AS is_current, created_at, expires_at FROM sessions
WHERE account_id = sqlc.arg(sub)::text::uuid AND expires_at > now() ORDER BY created_at DESC;

-- name: QueueOldSessions :exec
INSERT INTO revocations(account_id, kind, target)
SELECT sqlc.arg(sub)::text::uuid, 'session', sid FROM login_sessions WHERE session_digest IN
    (SELECT digest FROM sessions WHERE account_id = sqlc.arg(sub)::text::uuid ORDER BY created_at DESC, digest OFFSET 10)
ON CONFLICT DO NOTHING;

-- name: RemoveOldSessions :exec
DELETE FROM sessions WHERE digest IN
    (SELECT digest FROM sessions WHERE account_id = sqlc.arg(sub)::text::uuid ORDER BY created_at DESC, digest OFFSET 10);

-- name: EndSession :exec
DELETE FROM sessions WHERE digest = $1;

-- name: EndSessionsExcept :exec
DELETE FROM sessions WHERE account_id = sqlc.arg(sub)::text::uuid AND digest <> sqlc.arg(keep)::text;

-- name: CleanSessions :exec
DELETE FROM sessions WHERE expires_at < now();

-- name: CleanResets :exec
DELETE FROM password_resets WHERE expires_at < now();
