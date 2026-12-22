-- +goose Up
CREATE TABLE accounts (
    sub uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    identity text NOT NULL CHECK (identity IN ('student','staff')),
    privilege text NOT NULL CHECK (privilege IN ('user','admin','dev')),
    status text NOT NULL DEFAULT 'normal' CHECK (status IN ('normal','banned','deleted')),
    username text, nickname text, email text, email_verified_at timestamptz, password_hash text,
    created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(), deleted_at timestamptz,
    CHECK (identity <> 'student' OR privilege <> 'admin'),
    CHECK (email_verified_at IS NULL OR email IS NOT NULL),
    CHECK (CASE WHEN status='deleted' THEN deleted_at IS NOT NULL AND nickname IS NULL AND username IS NULL
             AND email IS NULL AND password_hash IS NULL
           ELSE deleted_at IS NULL AND nickname IS NOT NULL AND password_hash IS NOT NULL
             AND (identity='student' OR username IS NOT NULL) END)
);
CREATE UNIQUE INDEX accounts_nick ON accounts(lower(nickname));
CREATE UNIQUE INDEX accounts_email ON accounts(lower(email));

-- +goose StatementBegin
CREATE FUNCTION guard_identity() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.identity<>OLD.identity OR NEW.sub<>OLD.sub OR OLD.status='deleted' THEN
    RAISE EXCEPTION 'immutable account';
  END IF;
  NEW.updated_at=now();
  RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER account_guard BEFORE UPDATE ON accounts FOR EACH ROW EXECUTE FUNCTION guard_identity();

CREATE TABLE staff_profiles(account_id uuid PRIMARY KEY REFERENCES accounts);
CREATE TABLE roster_imports (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, actor uuid NOT NULL REFERENCES accounts,
    format text NOT NULL, file_bytes bigint NOT NULL, stats jsonb NOT NULL, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE roster_entries (
    student_id text PRIMARY KEY CHECK(student_id ~ '^[0-9]{8}$'),
    id uuid UNIQUE NOT NULL DEFAULT gen_random_uuid(),
    name text NOT NULL CHECK(length(name) BETWEEN 1 AND 100), grade_label text NOT NULL,
    grade smallint NOT NULL CHECK(grade BETWEEN 7 AND 12),
    division text NOT NULL CHECK(division IN ('本部','北校区','直升','国际部')),
    roster_status text NOT NULL CHECK(roster_status IN ('current','alumni')),
    manual boolean NOT NULL DEFAULT false, revision bigint NOT NULL DEFAULT 1,
    import_id bigint REFERENCES roster_imports, updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE roster_decisions (
    import_id bigint REFERENCES roster_imports, entry_id uuid REFERENCES roster_entries(id),
    keep_manual boolean NOT NULL, PRIMARY KEY(import_id,entry_id)
);
CREATE TABLE student_profiles (
    account_id uuid PRIMARY KEY REFERENCES accounts, student_id text UNIQUE REFERENCES roster_entries,
    grade smallint, division text, grade_label text, roster_status text CHECK(roster_status IN ('current','alumni')),
    created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(), deleted_at timestamptz,
    CHECK (num_nonnulls(student_id,grade,division,grade_label,roster_status) IN (0,5))
);
CREATE TABLE agreements (
    account_id uuid REFERENCES accounts, document text NOT NULL, version text NOT NULL,
    accepted_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY(account_id,document,version)
);
CREATE TABLE sessions (
    digest text PRIMARY KEY, account_id uuid NOT NULL REFERENCES accounts,
    created_at timestamptz NOT NULL DEFAULT now(), expires_at timestamptz NOT NULL
);
CREATE INDEX sessions_subject ON sessions(account_id);
CREATE TABLE login_sessions (
    sid text PRIMARY KEY, session_digest text NOT NULL REFERENCES sessions ON DELETE CASCADE
);
CREATE TABLE invitations (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(), digest text UNIQUE NOT NULL,
    email text, username text, identity text NOT NULL CHECK(identity IN ('student','staff')),
    privilege text NOT NULL CHECK(privilege IN ('user','admin','dev')), inviter uuid REFERENCES accounts,
    expires_at timestamptz NOT NULL DEFAULT now()+interval '24 hours', used_at timestamptz, cancelled_at timestamptz,
    CHECK(identity='staff' OR (privilege='dev' AND inviter IS NULL))
);
CREATE TABLE password_resets (
    digest text PRIMARY KEY, account_id uuid NOT NULL REFERENCES accounts, issuer uuid NOT NULL REFERENCES accounts,
    expires_at timestamptz NOT NULL DEFAULT now()+interval '1 hour'
);
CREATE TABLE clients (
    id text PRIMARY KEY, name text NOT NULL, public boolean NOT NULL, redirects text[] NOT NULL,
    scopes text[] NOT NULL CHECK ('openid'=ANY(scopes)), trusted boolean NOT NULL DEFAULT false,
    enabled boolean NOT NULL DEFAULT true,
    revision bigint NOT NULL DEFAULT 1,
    sync_state text NOT NULL DEFAULT 'ready' CHECK (sync_state IN ('ready','create','update','rotate')),
    sync_attempts integer NOT NULL DEFAULT 0,
    retry_at timestamptz NOT NULL DEFAULT now(),
    registration_id text NOT NULL DEFAULT gen_random_uuid()::text
);
CREATE TABLE app_grants (
    account_id uuid REFERENCES accounts, client_id text REFERENCES clients,
    scopes text[] NOT NULL, approved text[] NOT NULL, offline_approved text[] NOT NULL,
    ref uuid NOT NULL DEFAULT gen_random_uuid(), updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY(account_id,client_id)
);
CREATE TABLE revocations (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    account_id uuid NOT NULL REFERENCES accounts,
    kind text NOT NULL CHECK(kind IN ('login','session','consent')),
    target text NOT NULL, created_at timestamptz NOT NULL DEFAULT now(),
    attempts int NOT NULL DEFAULT 0, retry_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE(account_id,kind,target)
);
CREATE TABLE audit_log (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, actor text NOT NULL, target text NOT NULL,
    action text NOT NULL, fields text[] NOT NULL,
    result text NOT NULL DEFAULT 'success', created_at timestamptz NOT NULL DEFAULT now()
);
-- Keep the displayed reference and the exact search key identical, including historical events.
-- +goose StatementBegin
CREATE FUNCTION audit_ref(value text) RETURNS text
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE AS $$
    SELECT CASE WHEN value ~* '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
        THEN '#' || left(encode(sha256(convert_to(value, 'UTF8')), 'hex'), 12)
        ELSE value END
$$;
-- +goose StatementEnd
CREATE INDEX audit_target ON audit_log(target,id);
CREATE TABLE settings (key text PRIMARY KEY, value text NOT NULL);
INSERT INTO settings VALUES ('registration','open');
-- Dedicated runtime role provisioned separately from the schema owner in Compose.
-- +goose StatementBegin
DO $$ BEGIN
 IF EXISTS(SELECT FROM pg_roles WHERE rolname='auth_runtime') THEN
   GRANT USAGE ON SCHEMA public TO auth_runtime;
   GRANT SELECT,INSERT,UPDATE,DELETE ON accounts,staff_profiles,student_profiles,sessions,
     login_sessions,invitations,password_resets,clients,app_grants,revocations TO auth_runtime;
   GRANT SELECT,INSERT ON audit_log,roster_imports,roster_decisions,agreements TO auth_runtime;
   GRANT SELECT,INSERT ON roster_entries TO auth_runtime;
   GRANT UPDATE(name,grade_label,grade,division,roster_status,manual,revision,import_id,updated_at)
     ON roster_entries TO auth_runtime;
   GRANT SELECT,UPDATE ON settings TO auth_runtime;
   GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO auth_runtime;
 END IF;
END $$;
-- +goose StatementEnd

-- +goose Down
DROP TABLE settings,audit_log,revocations,app_grants,clients,password_resets,invitations,login_sessions,
sessions,agreements,student_profiles,roster_decisions,roster_entries,roster_imports,staff_profiles,accounts;
DROP FUNCTION guard_identity();
DROP FUNCTION audit_ref(text);
