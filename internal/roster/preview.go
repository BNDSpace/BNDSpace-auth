package roster

import (
	"encoding/json"

	"bndspace-auth/internal/accounts"
)

type Diff struct {
	Old      Row
	Next     Entry
	Kind     string
	Conflict bool
}
type Preview struct {
	Owner, Format, Version string
	Size                   int
	Changes                []Diff
	Stats                  map[string]int
}

func version(rows []Row) string { data, _ := json.Marshal(rows); return accounts.Digest(string(data)) }

func compare(old []Row, in []Entry) Preview {
	p := Preview{Version: version(old), Stats: map[string]int{}}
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
		case e.Status != r.Status && e.Status == "current":
			kind = "diff.returning"
		case e.Status != r.Status:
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
		if r.Role == "dev" {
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
			e.Status = "alumni"
			add(r, e)
		}
	}
	return p
}
