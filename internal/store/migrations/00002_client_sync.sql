-- +goose Up
-- The client row holds the desired configuration. Only ready revisions can issue grants.
ALTER TABLE clients
    ADD COLUMN revision bigint NOT NULL DEFAULT 1,
    ADD COLUMN sync_state text NOT NULL DEFAULT 'ready' CHECK (sync_state IN ('ready','create','update','rotate')),
    ADD COLUMN sync_attempts integer NOT NULL DEFAULT 0,
    ADD COLUMN retry_at timestamptz NOT NULL DEFAULT now(),
    ADD COLUMN registration_id text NOT NULL DEFAULT gen_random_uuid()::text;

-- +goose Down
ALTER TABLE clients DROP COLUMN revision, DROP COLUMN sync_state, DROP COLUMN sync_attempts,
    DROP COLUMN retry_at, DROP COLUMN registration_id;
