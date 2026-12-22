-- name: GetClient :one
SELECT * FROM clients WHERE id=$1;

-- name: ClientForEdit :one
-- A sync in progress must never make the global write lock wait for Hydra.
SELECT * FROM clients WHERE id=$1 FOR NO KEY UPDATE NOWAIT;

-- name: LockClientForRefresh :one
-- Concurrent refreshes may share a client. ClientForEdit fails fast until they finish.
SELECT id FROM clients WHERE id=$1 AND enabled AND sync_state='ready' FOR SHARE;

-- name: Clients :many
SELECT id, name, public, redirects, scopes, trusted, enabled,
       sync_state <> 'ready' AS pending,
       (NOT public AND sync_state IN ('create', 'rotate'))::boolean AS needs_secret
FROM clients ORDER BY id;

-- name: SaveClient :one
INSERT INTO clients(id, name, public, redirects, scopes, trusted, enabled, sync_state, retry_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now() + interval '15 seconds')
ON CONFLICT(id) DO UPDATE SET name = excluded.name, redirects = excluded.redirects, scopes = excluded.scopes,
    trusted = excluded.trusted, enabled = excluded.enabled, revision = clients.revision + 1,
    sync_state = excluded.sync_state, sync_attempts = 0, retry_at = excluded.retry_at
RETURNING revision;

-- name: ClaimClientSync :one
-- A foreground save can claim only its own revision. Workers never issue one-time secrets.
SELECT * FROM clients
WHERE sync_state <> 'ready' AND (
    (id = sqlc.arg(id)::text AND revision = sqlc.arg(revision)::bigint)
    OR (sqlc.arg(revision)::bigint = 0 AND retry_at <= now() AND (public OR sync_state = 'update'))
)
ORDER BY retry_at, id LIMIT 1 FOR NO KEY UPDATE SKIP LOCKED;

-- name: CompleteClientSync :exec
UPDATE clients SET sync_state = 'ready', sync_attempts = 0 WHERE id = $1;

-- name: RequireClientRegistration :exec
-- A missing confidential registration needs an interactive save to issue its secret.
UPDATE clients SET sync_state = 'create', sync_attempts = 0 WHERE id = $1 AND NOT public;

-- name: ScheduleClientSyncRetry :exec
UPDATE clients SET sync_attempts = sync_attempts + 1,
    retry_at = statement_timestamp() + least(300, power(2, least(sync_attempts, 9))) * interval '1 second'
WHERE id = $1;

-- name: ListGrants :many
SELECT c.id, c.name, g.scopes FROM app_grants g JOIN clients c ON c.id = g.client_id
WHERE account_id = sqlc.arg(sub)::text::uuid ORDER BY c.name;

-- name: GetGrant :one
SELECT scopes, approved, offline_approved, ref::text FROM app_grants
WHERE account_id = sqlc.arg(sub)::text::uuid AND client_id = sqlc.arg(client_id);

-- name: NewGrantRef :one
SELECT gen_random_uuid()::text AS ref;

-- name: SaveGrant :exec
INSERT INTO app_grants(account_id, client_id, scopes, approved, offline_approved, ref)
VALUES (sqlc.arg(sub)::text::uuid, sqlc.arg(client_id), sqlc.arg(scopes), sqlc.arg(approved), sqlc.arg(offline_approved), sqlc.arg(ref)::text::uuid)
ON CONFLICT(account_id, client_id) DO UPDATE SET
    scopes = excluded.scopes, approved = excluded.approved, offline_approved = excluded.offline_approved, updated_at = now();

-- name: LinkLoginSession :execrows
INSERT INTO login_sessions(sid, session_digest) VALUES ($1, $2)
ON CONFLICT(sid) DO UPDATE SET session_digest = excluded.session_digest
WHERE login_sessions.session_digest = excluded.session_digest;

-- name: LoginSessionLinked :one
SELECT EXISTS (SELECT FROM login_sessions WHERE sid = $1 AND session_digest = $2);

-- name: RevocationPending :one
SELECT EXISTS (
    SELECT FROM revocations WHERE account_id = sqlc.arg(sub)::text::uuid AND
    (kind = 'login' OR (kind = 'consent' AND target = sqlc.arg(client_id))
        OR (kind = 'session' AND target IN (sqlc.arg(sid)::text, sqlc.arg(login_sid)::text)))
);
