-- name: MatchStudent :one
-- A pending invitation holds the record, so nobody else can claim it first.
SELECT EXISTS(SELECT FROM student_profiles p WHERE p.student_id = sqlc.arg(student_id)
    AND p.real_name = sqlc.arg(real_name) AND p.roster_status = 'current' AND p.account_id IS NULL
    AND NOT EXISTS (SELECT FROM invitations i WHERE i.student_id = p.student_id
        AND i.used_at IS NULL AND i.cancelled_at IS NULL AND i.expires_at > now()));

-- name: BindStudent :execrows
UPDATE student_profiles p SET account_id = sqlc.arg(sub)::text::uuid, updated_at = now()
WHERE p.student_id = sqlc.arg(student_id) AND p.real_name = sqlc.arg(real_name)
  AND p.roster_status = 'current' AND p.account_id IS NULL
  AND NOT EXISTS (SELECT FROM invitations i WHERE i.student_id = p.student_id
      AND i.used_at IS NULL AND i.cancelled_at IS NULL AND i.expires_at > now())
  AND EXISTS (SELECT FROM accounts a WHERE a.sub = sqlc.arg(sub)::text::uuid AND a.identity='student' AND a.status='normal');

-- name: ListRoster :many
SELECT r.student_id, r.real_name, r.grade_label, r.grade, r.division, r.roster_status, r.id::text AS id,
       coalesce(r.account_id::text,'')::text AS sub, coalesce(a.privilege,'')::text AS privilege,
       r.revision, coalesce(r.import_id,0)::bigint AS import_id, r.manual
FROM student_profiles r LEFT JOIN accounts a ON a.sub = r.account_id
WHERE (sqlc.arg(search)::text = '' OR r.student_id = sqlc.arg(search) OR r.real_name ILIKE '%' || sqlc.arg(search) || '%')
  AND (sqlc.arg(student_id)::text = '' OR r.student_id = sqlc.arg(student_id))
  AND (sqlc.arg(grade)::text = '' OR r.grade::text = sqlc.arg(grade))
  AND (sqlc.arg(division)::text = '' OR r.division = sqlc.arg(division))
  AND (sqlc.arg(roster_status)::text = '' OR r.roster_status = sqlc.arg(roster_status))
  AND (sqlc.arg(bound)::text = '' OR (r.account_id IS NOT NULL) = (sqlc.arg(bound) = 'yes'))
  AND r.student_id > sqlc.arg(cursor)::text
ORDER BY r.student_id LIMIT nullif(sqlc.arg(page_size)::int, 0);

-- name: RecordImport :one
INSERT INTO roster_imports(actor, format, file_bytes, stats)
VALUES (sqlc.arg(actor)::text::uuid, sqlc.arg(format), sqlc.arg(file_bytes), sqlc.arg(stats)) RETURNING id;

-- name: RecordDecision :exec
INSERT INTO roster_decisions(import_id, entry_id, keep_manual)
VALUES (sqlc.arg(import_id), sqlc.arg(entry_id)::text::uuid, sqlc.arg(keep_manual));

-- name: AdvanceSnapshot :exec
UPDATE student_profiles SET import_id = sqlc.arg(batch)::bigint WHERE NOT manual AND import_id IS DISTINCT FROM sqlc.arg(batch);

-- name: SaveRosterEntry :one
INSERT INTO student_profiles(student_id, real_name, grade_label, grade, division, roster_status, manual, import_id)
VALUES (sqlc.arg(student_id), sqlc.arg(real_name), sqlc.arg(grade_label), sqlc.arg(grade), sqlc.arg(division), sqlc.arg(roster_status), sqlc.arg(manual), nullif(sqlc.arg(batch)::bigint, 0))
ON CONFLICT(student_id) DO UPDATE SET
    real_name = excluded.real_name, grade_label = excluded.grade_label, grade = excluded.grade,
    division = excluded.division, roster_status = excluded.roster_status, manual = excluded.manual,
    import_id = coalesce(excluded.import_id, student_profiles.import_id),
    revision = student_profiles.revision + 1, updated_at = now()
RETURNING id::text;
