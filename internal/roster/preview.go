package roster

import (
	"context"
	"encoding/json"
	"maps"
	"slices"
	"time"

	"bndspace-auth/internal/accounts"
	"bndspace-auth/internal/problem"
	"bndspace-auth/internal/store"
)

type Diff struct {
	Old      Row
	Next     Entry
	Kind     string
	Conflict bool
}

// Preview is a detached view. Only the saved plan can be committed.
type Preview struct {
	ID      string
	Changes []Diff
	Stats   map[string]int
}

type importPlan struct {
	Preview
	owner, format, version string
	size                   int
	expires                time.Time
}

const previewTTL = 15 * time.Minute

func (s *Service) Preview(ctx context.Context, key string, data []byte, ext string) (Preview, error) {
	in, err := Parse(data, ext)
	if err != nil {
		return Preview{}, err
	}
	var old []Row
	var owner string
	err = s.accounts.Manage(ctx, key, func(t *accounts.Change) error {
		owner = t.Actor
		var err error
		old, err = rows(ctx, t.Q, store.ListRosterParams{})
		return err
	})
	if err != nil {
		return Preview{}, err
	}
	plan := compare(old, in)
	plan.owner, plan.format, plan.size = owner, ext, len(data)
	return s.remember(plan), nil
}

func (s *Service) remember(plan importPlan) Preview {
	id := accounts.Random()
	plan.expires = time.Now().Add(previewTTL)
	s.previews.Store(id, &plan)
	time.AfterFunc(previewTTL, func() { s.previews.Delete(id) })
	return Preview{ID: id, Changes: slices.Clone(plan.Changes), Stats: maps.Clone(plan.Stats)}
}

func (s *Service) preview(id, actor string) (*importPlan, error) {
	value, ok := s.previews.Load(id)
	if !ok {
		return nil, problem.Expired
	}
	p, ok := value.(*importPlan)
	if !ok || !time.Now().Before(p.expires) {
		return nil, problem.Expired
	}
	if actor != p.owner {
		return nil, problem.Denied
	}
	return p, nil
}

type committingPreview struct{ plan *importPlan }

func (s *Service) reservePreview(id string, p *importPlan) error {
	if !time.Now().Before(p.expires) || !s.previews.CompareAndSwap(id, p, committingPreview{p}) {
		return problem.Expired
	}
	return nil
}

// Reserve before the transaction releases its lock. Only a confirmed rollback
// can restore the original plan, and its expiry timer always wins.
func (s *Service) finishPreview(ctx context.Context, key, id string, apply func(*accounts.Change, *importPlan) error) error {
	var reserved *importPlan
	err := s.accounts.Manage(ctx, key, func(t *accounts.Change) error {
		p, err := s.preview(id, t.Actor)
		if err != nil {
			return err
		}
		if apply != nil {
			if err := apply(t, p); err != nil {
				return err
			}
		}
		if err := s.reservePreview(id, p); err != nil {
			return err
		}
		reserved = p
		return nil
	})
	if reserved != nil {
		if err != nil && store.CommitRolledBack(err) {
			s.previews.CompareAndSwap(id, committingPreview{reserved}, reserved)
		} else {
			s.previews.CompareAndDelete(id, committingPreview{reserved})
		}
	}
	return err
}

func (s *Service) CancelPreview(ctx context.Context, key, id string) error {
	return s.finishPreview(ctx, key, id, nil)
}

func version(rows []Row) string { data, _ := json.Marshal(rows); return accounts.Digest(string(data)) }

func compare(old []Row, in []Entry) importPlan {
	p := importPlan{version: version(old), Preview: Preview{Stats: map[string]int{}}}
	prev := make(map[string]Row, len(old))
	for _, r := range old {
		prev[r.StudentID] = r
	}
	add := func(r Row, e Entry) {
		if e == r.Entry && !r.Manual {
			return
		}
		kind := "diff.changed"
		switch {
		case r.StudentID == "":
			kind = "diff.added"
		case e == r.Entry:
			kind = "diff.matched"
		case e.RosterStatus != r.RosterStatus && e.RosterStatus == "current":
			kind = "diff.returning"
		case e.RosterStatus != r.RosterStatus:
			kind = "diff.leaving"
		}
		d := Diff{r, e, kind, r.Manual && e != r.Entry}
		p.Changes = append(p.Changes, d)
		p.Stats[kind]++
		if d.Conflict {
			p.Stats["diff.conflict"]++
		}
		if r.Sub != "" {
			p.Stats["diff.linked"]++
		}
		if r.Privilege == "dev" {
			p.Stats["diff.dev"]++
		}
	}
	for _, e := range in {
		add(prev[e.StudentID], e)
		delete(prev, e.StudentID)
	}
	for _, r := range old {
		if _, ok := prev[r.StudentID]; ok {
			e := r.Entry
			e.RosterStatus = "alumni"
			add(r, e)
		}
	}
	return p
}
