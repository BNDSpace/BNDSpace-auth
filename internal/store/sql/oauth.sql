-- name: GetClient :one
SELECT * FROM clients WHERE id=$1;

-- name: Clients :many
SELECT * FROM clients ORDER BY id;

-- name: SaveClient :exec
INSERT INTO clients(id, name, public, redirects, scopes, trusted, enabled)
VALUES ($1, $2, $3, $4, $5, $6, $7)
ON CONFLICT(id) DO UPDATE SET name = excluded.name, redirects = excluded.redirects, scopes = excluded.scopes,
    trusted = excluded.trusted, enabled = excluded.enabled;

-- name: ListGrants :many
SELECT c.id, c.name, g.scopes FROM app_grants g JOIN clients c ON c.id = g.client_id
WHERE account_id = sqlc.arg(sub)::text::uuid ORDER BY c.name;

-- name: GetGrant :one
SELECT scopes, approved, offline_approved, ref::text FROM app_grants
WHERE account_id = sqlc.arg(sub)::text::uuid AND client_id = sqlc.arg(client_id);

-- name: SaveGrant :one
INSERT INTO app_grants(account_id, client_id, scopes, approved, offline_approved)
VALUES (sqlc.arg(sub)::text::uuid, sqlc.arg(client_id), sqlc.arg(scopes), sqlc.arg(approved), sqlc.arg(offline_approved))
ON CONFLICT(account_id, client_id) DO UPDATE SET
    scopes = excluded.scopes, approved = excluded.approved, offline_approved = excluded.offline_approved, updated_at = now()
RETURNING ref::text;

-- name: LinkLoginSession :execrows
INSERT INTO login_sessions(sid, session_digest) VALUES ($1, $2)
ON CONFLICT(sid) DO UPDATE SET session_digest = excluded.session_digest
WHERE login_sessions.session_digest = excluded.session_digest;

-- name: RevocationPending :one
SELECT EXISTS (
    SELECT FROM revocations WHERE account_id = sqlc.arg(sub)::text::uuid AND
    (kind = 'login' OR (kind = 'consent' AND target = sqlc.arg(client_id))
        OR (kind = 'session' AND target IN (sqlc.arg(sid)::text, sqlc.arg(login_sid)::text)))
);
