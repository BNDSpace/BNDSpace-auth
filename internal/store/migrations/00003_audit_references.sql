-- +goose Up
-- Keep the displayed reference and the exact search key identical, including historical events.
-- +goose StatementBegin
CREATE FUNCTION audit_ref(value text) RETURNS text
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE AS $$
    SELECT CASE WHEN value ~* '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
        THEN '#' || left(encode(sha256(convert_to(value, 'UTF8')), 'hex'), 12)
        ELSE value END
$$;
-- +goose StatementEnd

-- +goose Down
DROP FUNCTION audit_ref(text);
