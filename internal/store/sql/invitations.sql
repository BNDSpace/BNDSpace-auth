-- name: CreateInvitation :one
INSERT INTO invitations(digest, email, identity, privilege, real_name, inviter, student_id)
VALUES (sqlc.arg(digest), sqlc.arg(email)::text, sqlc.arg(identity), sqlc.arg(privilege), nullif(sqlc.arg(real_name)::text, ''), nullif(sqlc.arg(inviter)::text, '')::uuid, nullif(sqlc.arg(student_id)::text, ''))
RETURNING id::text;

-- name: PendingInvitations :many
SELECT id::text, coalesce(email,'')::text AS email, identity, privilege, expires_at
FROM invitations
WHERE cancelled_at IS NULL AND used_at IS NULL AND expires_at > now()
    AND (sqlc.arg(is_dev)::boolean OR privilege = 'user')
ORDER BY expires_at;

-- name: CancelInvitation :execrows
UPDATE invitations SET cancelled_at = now(), email = NULL, real_name = NULL
WHERE id = sqlc.arg(id)::text::uuid AND used_at IS NULL AND cancelled_at IS NULL
    AND (privilege = 'user' OR sqlc.arg(is_dev)::boolean);

-- name: CancelStudentInvitations :exec
UPDATE invitations SET cancelled_at = now(), email = NULL, real_name = NULL
WHERE student_id = sqlc.arg(student_id)::text AND used_at IS NULL AND cancelled_at IS NULL;

-- name: InvitationInfo :one
SELECT identity, privilege FROM invitations
WHERE digest = $1 AND used_at IS NULL AND cancelled_at IS NULL AND expires_at > now();

-- name: InvitationForUpdate :one
SELECT coalesce(email,'')::text AS email, identity, privilege, coalesce(real_name,'')::text AS real_name,
       coalesce(inviter::text,'')::text AS inviter, coalesce(student_id,'')::text AS student_id
FROM invitations
WHERE digest = $1 AND used_at IS NULL AND cancelled_at IS NULL AND expires_at > now()
FOR UPDATE;

-- name: ConsumeInvitation :exec
UPDATE invitations SET used_at = now(), email = NULL, real_name = NULL WHERE digest = $1;

-- name: CleanInvitations :exec
UPDATE invitations SET real_name = NULL, email = NULL WHERE expires_at < now() AND email IS NOT NULL;
