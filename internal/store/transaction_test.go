package store

import (
	"io"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestCommitRolledBack(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"rollback", pgx.ErrTxCommitRollback, true},
		{"deferred constraint", &pgconn.PgError{Severity: "ERROR", Code: "23503"}, true},
		{"connection lost", io.ErrUnexpectedEOF, false},
		{"transaction outcome unknown", &pgconn.PgError{Severity: "ERROR", Code: "08007"}, false},
		{"statement outcome unknown", &pgconn.PgError{Severity: "ERROR", Code: "40003"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := CommitRolledBack(tc.err); got != tc.want {
				t.Fatalf("CommitRolledBack = %t, want %t", got, tc.want)
			}
		})
	}
}
