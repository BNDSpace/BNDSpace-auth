package integration

import (
	"testing"

	"bndspace-auth/internal/store"

	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
)

func TestInitialMigrationRoundTrip(t *testing.T) {
	// The fixture sets up Goose with the embedded migrations in a private schema.
	s, _, _ := fixture(t)
	ctx := t.Context()
	db := stdlib.OpenDBFromPool(s.owner)
	defer db.Close()

	check(t, store.Migrate(ctx, s.owner))
	version, err := goose.GetDBVersionContext(ctx, db)
	check(t, err)
	if version != 1 {
		t.Fatalf("initial migration version = %d", version)
	}
	check(t, goose.DownContext(ctx, db, "migrations"))
	var remaining int
	check(t, s.owner.QueryRow(ctx, `SELECT count(*) FROM (
		SELECT tablename FROM pg_tables WHERE schemaname=current_schema() AND tablename <> 'goose_db_version'
		UNION ALL
		SELECT proname FROM pg_proc WHERE pronamespace=current_schema()::regnamespace
	) AS objects`).Scan(&remaining))
	if remaining != 0 {
		t.Fatalf("%d objects remained after rollback", remaining)
	}

	check(t, store.Migrate(ctx, s.owner))
	_, err = s.DB.Exec(ctx, `SELECT audit_ref(id), revision, sync_state, sync_attempts, retry_at, registration_id FROM clients`)
	check(t, err)
}
