-- name: EmptyDirectory :one
SELECT NOT EXISTS (SELECT FROM accounts);

-- name: CreateAccount :one
INSERT INTO accounts(identity, privilege, nickname, email, email_verified_at, password_hash)
VALUES (sqlc.arg(identity), sqlc.arg(privilege), sqlc.arg(nickname)::text, sqlc.arg(email)::text, now(), sqlc.arg(password_hash)::text)
RETURNING sub::text;

-- name: CreateStaffProfile :exec
INSERT INTO staff_profiles(account_id, real_name) VALUES (sqlc.arg(sub)::text::uuid, sqlc.arg(real_name));

-- name: DeleteStaffProfile :exec
DELETE FROM staff_profiles WHERE account_id = sqlc.arg(sub)::text::uuid;

-- name: AcceptAgreements :exec
INSERT INTO agreements(account_id, document, version)
VALUES (sqlc.arg(sub)::text::uuid, 'age14', '1'),
       (sqlc.arg(sub)::text::uuid, 'privacy', sqlc.arg(privacy)),
       (sqlc.arg(sub)::text::uuid, 'terms', sqlc.arg(terms))
ON CONFLICT DO NOTHING;

-- name: UnbindStudent :exec
UPDATE student_profiles SET account_id = NULL, updated_at = now()
WHERE account_id = sqlc.arg(sub)::text::uuid;

-- name: DeleteAccount :exec
UPDATE accounts SET status = 'deleted', deleted_at = now(), nickname = NULL,
    email = NULL, email_verified_at = NULL, password_hash = NULL
WHERE sub = sqlc.arg(sub)::text::uuid;

-- name: SetPrivilege :exec
UPDATE accounts SET privilege = sqlc.arg(privilege) WHERE sub = sqlc.arg(sub)::text::uuid;

-- name: SetStatus :exec
UPDATE accounts SET status = sqlc.arg(status) WHERE sub = sqlc.arg(sub)::text::uuid;

-- name: SetNickname :exec
UPDATE accounts SET nickname = sqlc.arg(nickname)::text WHERE sub = sqlc.arg(sub)::text::uuid;

-- name: SetEmail :exec
UPDATE accounts SET email = sqlc.arg(email)::text, email_verified_at = now() WHERE sub = sqlc.arg(sub)::text::uuid;

-- name: SetPassword :exec
UPDATE accounts SET password_hash = sqlc.arg(password_hash)::text WHERE sub = sqlc.arg(sub)::text::uuid;

-- name: EmailInUse :one
SELECT EXISTS (SELECT FROM accounts WHERE lower(email) = lower(sqlc.arg(email)::text));
