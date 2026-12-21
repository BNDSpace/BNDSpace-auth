-- name: EmptyDirectory :one
SELECT NOT EXISTS (SELECT FROM accounts);

-- name: CreateAccount :one
INSERT INTO accounts(identity, privilege, username, nickname, email, email_verified_at, password_hash)
VALUES (sqlc.arg(identity), sqlc.arg(privilege), sqlc.arg(username)::text, sqlc.arg(nickname)::text, sqlc.arg(email)::text, now(), sqlc.arg(password_hash)::text)
RETURNING sub::text;

-- name: CreateStaffProfile :exec
INSERT INTO staff_profiles(account_id) VALUES (sqlc.arg(sub)::text::uuid);

-- name: AcceptAgreements :exec
INSERT INTO agreements(account_id, document, version)
VALUES (sqlc.arg(sub)::text::uuid, 'age14', '1'),
       (sqlc.arg(sub)::text::uuid, 'privacy', sqlc.arg(privacy)),
       (sqlc.arg(sub)::text::uuid, 'terms', sqlc.arg(terms))
ON CONFLICT DO NOTHING;

-- name: SetAccountName :exec
UPDATE accounts SET username = sqlc.arg(username)::text WHERE sub = sqlc.arg(sub)::text::uuid;

-- name: BindStudent :exec
INSERT INTO student_profiles(account_id, student_id, grade, division, grade_label, roster_status)
VALUES (sqlc.arg(sub)::text::uuid, sqlc.arg(student_id)::text, sqlc.arg(grade)::smallint, sqlc.arg(division)::text, sqlc.arg(grade_label)::text, sqlc.arg(roster_status)::text)
ON CONFLICT(account_id) DO UPDATE SET
    student_id = excluded.student_id, grade = excluded.grade, division = excluded.division,
    grade_label = excluded.grade_label, roster_status = excluded.roster_status, updated_at = now();

-- name: UnbindStudent :exec
UPDATE student_profiles SET student_id = NULL, grade = NULL, division = NULL, grade_label = NULL,
    roster_status = NULL, updated_at = now(), deleted_at = CASE WHEN sqlc.arg(deleting)::boolean THEN now() ELSE NULL END
WHERE account_id = sqlc.arg(sub)::text::uuid;

-- name: ClearAccountName :exec
UPDATE accounts SET username = NULL WHERE sub = sqlc.arg(sub)::text::uuid;

-- name: DeleteAccount :exec
UPDATE accounts SET status = 'deleted', deleted_at = now(), username = NULL, nickname = NULL,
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
