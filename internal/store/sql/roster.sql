-- name: MatchStudent :one
SELECT student_id, name AS real_name, grade_label, grade, division, roster_status
FROM roster_entries r WHERE r.student_id = sqlc.arg(student_id) AND name = sqlc.arg(real_name) AND roster_status = 'current'
    AND NOT EXISTS (SELECT FROM student_profiles s WHERE s.student_id = sqlc.arg(student_id));

-- name: ListRoster :many
SELECT r.student_id, r.name AS real_name, r.grade_label, r.grade, r.division, r.roster_status, r.id::text AS id,
       coalesce(s.account_id::text,'')::text AS sub, coalesce(a.privilege,'')::text AS privilege,
       r.revision, coalesce(r.import_id,0)::bigint AS import_id, r.manual
FROM roster_entries r LEFT JOIN student_profiles s USING(student_id) LEFT JOIN accounts a ON a.sub = s.account_id
WHERE (sqlc.arg(search)::text = '' OR r.student_id = sqlc.arg(search) OR r.name ILIKE '%' || sqlc.arg(search) || '%')
  AND (sqlc.arg(student_id)::text = '' OR r.student_id = sqlc.arg(student_id))
  AND (sqlc.arg(grade)::text = '' OR r.grade::text = sqlc.arg(grade))
  AND (sqlc.arg(division)::text = '' OR r.division = sqlc.arg(division))
  AND (sqlc.arg(roster_status)::text = '' OR r.roster_status = sqlc.arg(roster_status))
  AND (sqlc.arg(bound)::text = '' OR (s.account_id IS NOT NULL) = (sqlc.arg(bound) = 'yes'))
  AND r.student_id > sqlc.arg(cursor)::text
ORDER BY r.student_id LIMIT nullif(sqlc.arg(page_size)::int, 0);

-- name: RecordImport :one
INSERT INTO roster_imports(actor, format, file_bytes, stats)
VALUES (sqlc.arg(actor)::text::uuid, sqlc.arg(format), sqlc.arg(file_bytes), sqlc.arg(stats)) RETURNING id;

-- name: RecordDecision :exec
INSERT INTO roster_decisions(import_id, entry_id, keep_manual)
VALUES (sqlc.arg(import_id), sqlc.arg(entry_id)::text::uuid, sqlc.arg(keep_manual));

-- name: AdvanceSnapshot :exec
UPDATE roster_entries SET import_id = sqlc.arg(batch)::bigint WHERE NOT manual AND import_id IS DISTINCT FROM sqlc.arg(batch);

-- name: SaveRosterEntry :one
INSERT INTO roster_entries(student_id, name, grade_label, grade, division, roster_status, manual, import_id)
VALUES (sqlc.arg(student_id), sqlc.arg(real_name), sqlc.arg(grade_label), sqlc.arg(grade), sqlc.arg(division), sqlc.arg(roster_status), sqlc.arg(manual), nullif(sqlc.arg(batch)::bigint, 0))
ON CONFLICT(student_id) DO UPDATE SET
    name = excluded.name, grade_label = excluded.grade_label, grade = excluded.grade,
    division = excluded.division, roster_status = excluded.roster_status, manual = excluded.manual,
    import_id = coalesce(excluded.import_id, roster_entries.import_id),
    revision = roster_entries.revision + 1, updated_at = now()
RETURNING id::text;
