package roster

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"bndspace-auth/internal/accounts"
	"bndspace-auth/internal/problem"
	"bndspace-auth/internal/store"
)

type Service struct {
	accounts *accounts.Directory
	queries  *store.Queries
}

func New(directory *accounts.Directory, q *store.Queries) *Service {
	return &Service{accounts: directory, queries: q}
}

type Filter struct{ Search, Grade, Division, Status, Bound, After string }

func (s *Service) List(ctx context.Context, viewer accounts.Account, f Filter) ([]Row, error) {
	if !viewer.Manager() {
		return nil, problem.Denied
	}
	return rows(ctx, s.queries, store.ListRosterParams{Search: f.Search, Grade: f.Grade, Division: f.Division, Status: f.Status, Bound: f.Bound, Cursor: f.After, PageSize: 100})
}

func rows(ctx context.Context, q *store.Queries, params store.ListRosterParams) ([]Row, error) {
	records, err := q.ListRoster(ctx, params)
	if err != nil {
		return nil, err
	}
	out := make([]Row, len(records))
	for i, r := range records {
		out[i] = Row{Entry: Entry{StudentID: r.StudentID, Name: r.Name, Label: r.GradeLabel, Grade: int(r.Grade), Division: r.Division, Status: r.RosterStatus},
			ID: r.ID, Sub: r.Sub, Role: r.Role, Revision: r.Revision, ImportID: r.ImportID, Manual: r.Manual}
	}
	return out, nil
}

func Match(ctx context.Context, t *accounts.Change, id, name string) (Entry, error) {
	r, err := t.Q.MatchStudent(ctx, store.MatchStudentParams{StudentID: id, Name: name})
	if errors.Is(err, store.ErrNotFound) {
		return Entry{}, problem.MatchFailed
	}
	if err != nil {
		return Entry{}, err
	}
	return Entry{StudentID: r.StudentID, Name: r.Name, Label: r.GradeLabel, Grade: int(r.Grade), Division: r.Division, Status: r.RosterStatus}, nil
}

func Bind(ctx context.Context, t *accounts.Change, sub string, e Entry) error {
	if err := t.Q.SetAccountName(ctx, store.SetAccountNameParams{Sub: sub, Username: e.Name}); err != nil {
		return err
	}
	return t.Q.BindStudent(ctx, store.BindStudentParams{Sub: sub, StudentID: e.StudentID, Grade: int16(e.Grade), Division: e.Division, GradeLabel: e.Label, RosterStatus: e.Status})
}

func (s *Service) Rebind(ctx context.Context, key, id, name string) error {
	return s.accounts.Write(ctx, key, func(t *accounts.Change) error {
		a := t.User
		if a.Identity != "student" || a.StudentID != "" || !a.Agreed {
			return problem.Denied
		}
		entry, err := Match(ctx, t, id, name)
		if err != nil {
			return err
		}
		if err = Bind(ctx, t, a.Sub, entry); err != nil {
			return err
		}
		return t.Audit(a.Sub, "bind", "", "student_id", "username", "grade")
	})
}

func (s *Service) Preview(ctx context.Context, key string, data []byte, ext string) (p Preview, err error) {
	in, err := Parse(data, ext)
	if err != nil {
		return p, err
	}
	err = s.accounts.Manage(ctx, key, func(t *accounts.Change) error {
		old, err := rows(ctx, t.Q, store.ListRosterParams{})
		if err != nil {
			return err
		}
		p = compare(old, in)
		p.Owner = t.Actor
		p.Format = ext
		p.Size = len(data)
		return nil
	})
	return
}

func (s *Service) Edit(ctx context.Context, key string, e Entry, revision int64, reason string) error {
	if err := e.normalize(); err != nil || reason == "" {
		return problem.Invalid
	}
	return s.accounts.Manage(ctx, key, func(t *accounts.Change) error {
		rows, err := rows(ctx, t.Q, store.ListRosterParams{StudentID: e.StudentID})
		if err != nil {
			return err
		}
		var old Row
		if len(rows) > 0 {
			old = rows[0]
		}
		if revision != old.Revision {
			return problem.Stale
		}
		return saveRow(ctx, t, old, e, 0, reason)
	})
}

func (s *Service) Import(ctx context.Context, key string, p Preview, choice map[string]string) error {
	return s.accounts.Manage(ctx, key, func(t *accounts.Change) error {
		if t.Actor != p.Owner {
			return problem.Denied
		}
		rows, err := rows(ctx, t.Q, store.ListRosterParams{})
		if err != nil {
			return err
		}
		if version(rows) != p.Version {
			return problem.Stale
		}
		for _, d := range p.Changes {
			if d.Conflict && choice[d.Old.ID] != "keep" && choice[d.Old.ID] != "take" {
				return problem.Key("errors.conflict")
			}
		}

		stats, err := json.Marshal(p.Stats)
		if err != nil {
			return err
		}
		batch, err := t.Q.RecordImport(ctx, store.RecordImportParams{Actor: t.Actor, Format: p.Format, FileBytes: int64(p.Size), Stats: stats})
		if err != nil {
			return err
		}
		for _, d := range p.Changes {
			if d.Conflict {
				keep := choice[d.Old.ID] == "keep"
				if err = t.Q.RecordDecision(ctx, store.RecordDecisionParams{ImportID: batch, EntryID: d.Old.ID, KeepManual: keep}); err != nil {
					return err
				}
				if keep {
					continue
				}
			}
			if err = saveRow(ctx, t, d.Old, d.Next, batch, ""); err != nil {
				return err
			}
		}
		// Unchanged non-manual rows also belong to this snapshot.
		if err = t.Q.AdvanceSnapshot(ctx, batch); err != nil {
			return err
		}
		return t.Audit(fmt.Sprint(batch), "roster.import", "")
	})
}

func saveRow(ctx context.Context, t *accounts.Change, old Row, e Entry, batch int64, reason string) error {
	id, err := t.Q.SaveRosterEntry(ctx, store.SaveRosterEntryParams{
		StudentID: e.StudentID, Name: e.Name, GradeLabel: e.Label, Grade: int16(e.Grade), Division: e.Division, RosterStatus: e.Status,
		Manual: batch == 0, Batch: batch,
	})
	if err != nil {
		return err
	}
	fields := []string{}
	if old.Name != e.Name {
		fields = append(fields, "name")
	}
	if old.Label != e.Label {
		fields = append(fields, "grade_label", fmt.Sprintf("grade:%d->%d", old.Grade, e.Grade))
	}
	if old.Division != e.Division {
		fields = append(fields, "division")
	}
	if old.Status != e.Status {
		fields = append(fields, "roster_status:"+e.Status)
	}
	if old.Sub != "" && e != old.Entry {
		if err = Bind(ctx, t, old.Sub, e); err != nil {
			return err
		}
		if err = t.Audit(old.Sub, "roster.sync", "", fields...); err != nil {
			return err
		}
	}
	action := "roster.manual"
	if batch != 0 {
		action = "roster.snapshot"
	}
	return t.Audit(id, action, reason, fields...)
}
