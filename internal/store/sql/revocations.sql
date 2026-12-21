-- name: RevokeIncompatibleGrants :exec
WITH gone AS (
    DELETE FROM app_grants WHERE client_id = sqlc.arg(client_id) AND (NOT sqlc.arg(enabled)::boolean OR NOT(scopes <@ sqlc.arg(scopes)::text[]))
    RETURNING account_id, client_id
)
INSERT INTO revocations(account_id, kind, target) SELECT account_id, 'consent', client_id FROM gone
ON CONFLICT DO NOTHING;

-- name: RevokeGrant :exec
WITH gone AS (
    DELETE FROM app_grants WHERE account_id = sqlc.arg(sub)::text::uuid AND client_id = sqlc.arg(client_id)
    RETURNING account_id, client_id
)
INSERT INTO revocations(account_id, kind, target) SELECT account_id, 'consent', client_id FROM gone
ON CONFLICT DO NOTHING;

-- name: QueueSession :exec
INSERT INTO revocations(account_id, kind, target)
SELECT sqlc.arg(sub)::text::uuid, 'session', sid FROM login_sessions WHERE session_digest = sqlc.arg(digest)
ON CONFLICT DO NOTHING;

-- name: QueueLogin :exec
INSERT INTO revocations(account_id, kind, target) VALUES (sqlc.arg(sub)::text::uuid, 'login', '') ON CONFLICT DO NOTHING;

-- name: UnlinkSessions :exec
DELETE FROM login_sessions WHERE session_digest IN (SELECT digest FROM sessions WHERE account_id = sqlc.arg(sub)::text::uuid);

-- name: QueueGrants :exec
INSERT INTO revocations(account_id, kind, target)
SELECT account_id, 'consent', client_id FROM app_grants WHERE account_id = sqlc.arg(sub)::text::uuid
ON CONFLICT DO NOTHING;

-- name: ForgetGrants :exec
DELETE FROM app_grants WHERE account_id = sqlc.arg(sub)::text::uuid;

-- name: RotateGrantRefs :exec
UPDATE app_grants SET ref = gen_random_uuid() WHERE account_id = sqlc.arg(sub)::text::uuid;

-- name: ClaimRevocation :one
SELECT id, account_id::text, kind, target FROM revocations WHERE retry_at <= now()
ORDER BY id LIMIT 1 FOR UPDATE SKIP LOCKED;

-- name: CompleteRevocation :exec
DELETE FROM revocations WHERE id = $1;

-- name: RetryRevocation :exec
UPDATE revocations SET attempts = attempts + 1,
    retry_at = now() + least(300, power(2, least(attempts, 9))) * interval '1 second'
WHERE id = $1;
