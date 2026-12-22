package integration

import (
	"errors"
	"strings"
	"testing"

	"bndspace-auth/internal/accounts"
	"bndspace-auth/internal/problem"
	"bndspace-auth/internal/roster"
	"bndspace-auth/internal/testsheet"
)

func TestRosterPreviewLifecycle(t *testing.T) {
	s, raw, dev := fixture(t)
	ctx, key := t.Context(), accounts.Digest(raw)
	_, otherKey := invite(t, s, key, "staff", "admin")
	entry := roster.Entry{StudentID: "00000011", RealName: "Sample", Label: "初一", RosterStatus: "current"}
	check(t, s.Roster.Edit(ctx, key, entry, 0))
	preview := func() roster.Preview {
		t.Helper()
		p, err := s.Roster.Preview(ctx, key, testsheet.XLSX(t, []string{"学号", "姓名", "年级"}, []string{"00000011", "Sample", "初二"}), ".xlsx")
		check(t, err)
		if len(p.Changes) != 1 || !p.Changes[0].Conflict {
			t.Fatal("expected one manual conflict")
		}
		return p
	}

	p := preview()
	if err := s.Roster.CancelPreview(ctx, otherKey, p.ID); !errors.Is(err, problem.Denied) {
		t.Fatalf("other manager cancelled preview: %v", err)
	}
	check(t, s.Roster.CancelPreview(ctx, key, p.ID))
	if err := s.Roster.Import(ctx, key, p.ID, nil); !errors.Is(err, problem.Expired) {
		t.Fatalf("cancelled preview: %v", err)
	}

	p = preview()
	keep := map[string]string{p.Changes[0].Old.ID: "keep"}
	// A caller can edit the view, but the plan and required decisions are private.
	p.Changes[0].Conflict = false
	p.Stats["diff.conflict"] = 0
	if err := s.Roster.Import(ctx, otherKey, p.ID, keep); !errors.Is(err, problem.Denied) {
		t.Fatalf("other manager used preview: %v", err)
	}
	if err := s.Roster.Import(ctx, key, p.ID, nil); !errors.Is(err, problem.Key("errors.conflict")) {
		t.Fatalf("missing decision: %v", err)
	}

	// Keeping the only manual row leaves the roster version unchanged.
	// Exactly one confirmation can succeed even in that case.
	done := make(chan error, 2)
	for range 2 {
		go func() { done <- s.Roster.Import(ctx, key, p.ID, keep) }()
	}
	a, b := <-done, <-done
	if !(a == nil && errors.Is(b, problem.Expired) || b == nil && errors.Is(a, problem.Expired)) {
		t.Fatalf("overlapping confirmations: %v, %v", a, b)
	}
	events, err := s.Admin.Audit(ctx, dev, "roster.import", 100)
	check(t, err)
	if len(events.Items) != 1 {
		t.Fatalf("got %d import events", len(events.Items))
	}
	rows, err := s.Roster.List(ctx, dev, roster.Filter{})
	check(t, err)
	if len(rows.Items) != 1 || !rows.Items[0].Manual || rows.Items[0].Label != entry.Label {
		t.Fatal("keep decision changed the manual entry")
	}
}

func TestRosterPreviewSurvivesCommitRollback(t *testing.T) {
	s, raw, dev := fixture(t)
	ctx, key := t.Context(), accounts.Digest(raw)
	p, err := s.Roster.Preview(ctx, key, testsheet.XLSX(t, []string{"学号", "姓名", "年级"}, []string{"00000011", "Sample", "初二"}), ".xlsx")
	check(t, err)

	// All statements succeed. PostgreSQL rejects only the final COMMIT.
	_, err = s.owner.Exec(ctx, `CREATE FUNCTION reject_import() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN RAISE EXCEPTION 'reject test import'; END $$;
		CREATE CONSTRAINT TRIGGER reject_import AFTER INSERT ON roster_imports
		DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION reject_import()`)
	check(t, err)
	if err = s.Roster.Import(ctx, key, p.ID, nil); err == nil || !strings.Contains(err.Error(), "reject test import") {
		t.Fatalf("expected commit failure, got %v", err)
	}
	_, err = s.owner.Exec(ctx, "DROP TRIGGER reject_import ON roster_imports")
	check(t, err)
	rows, err := s.Roster.List(ctx, dev, roster.Filter{})
	check(t, err)
	if len(rows.Items) != 0 {
		t.Fatal("rolled-back import changed the roster")
	}
	check(t, s.Roster.Import(ctx, key, p.ID, nil))
	if err = s.Roster.Import(ctx, key, p.ID, nil); !errors.Is(err, problem.Expired) {
		t.Fatalf("successful retry did not consume the preview: %v", err)
	}
	events, err := s.Admin.Audit(ctx, dev, "roster.import", 100)
	check(t, err)
	if len(events.Items) != 1 {
		t.Fatalf("expected one committed import, got %d", len(events.Items))
	}
}
