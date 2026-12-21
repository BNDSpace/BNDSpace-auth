package auth

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"bndspace-auth/internal/store"
	"github.com/extrame/xls"
	"github.com/jackc/pgx/v5"
	"github.com/xuri/excelize/v2"
)

type Entry struct {
	StudentID, Name, Label string
	Grade                  int
	Division, Status       string
}
type Row struct {
	Entry
	ID, Sub, Role      string
	Revision, ImportID int64
	Manual             bool
}

var studentNumber = regexp.MustCompile(`^[0-9]{8}$`)
var grades = func() map[string]int {
	m := map[string]int{}
	for i, label := range []string{"初一", "初二", "初三", "高一", "高二", "高三"} {
		m[label] = i + 7
		if i < 3 {
			m["北校区"+label] = i + 7
		} else {
			m[fmt.Sprintf("国际部%sGrade%d", label, i+7)] = i + 7
		}
		m["直升"+[]string{"七", "八", "九", "十", "十一", "十二"}[i]+"年级"] = i + 7
	}
	return m
}()

func (e *Entry) normalize() error {
	e.Grade = grades[e.Label]
	if !studentNumber.MatchString(e.StudentID) || !validName(e.Name) || e.Grade == 0 || (e.Status != "current" && e.Status != "alumni") {
		return invalid
	}
	e.Division = "本部"
	for _, d := range []string{"北校区", "直升", "国际部"} {
		if strings.HasPrefix(e.Label, d) {
			e.Division = d
		}
	}
	return nil
}

type invalidRow int

func (r invalidRow) Error() string { return "errors.row" }

const badSheet problem = "errors.sheet"

func sheet(data []byte, ext string) (rows [][]string, err error) {
	switch ext {
	case ".csv":
		if !utf8.Valid(data) {
			return nil, badSheet
		}
		return csv.NewReader(bytes.NewReader(bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf}))).ReadAll()
	case ".xlsx":
		f, err := excelize.OpenReader(bytes.NewReader(data), excelize.Options{UnzipSizeLimit: 64 << 20, UnzipXMLSizeLimit: 8 << 20})
		if err != nil {
			return nil, err
		}
		defer f.Close()
		if f.SheetCount != 1 {
			return nil, badSheet
		}
		return f.GetRows(f.GetSheetList()[0])
	case ".xls":
		f, err := xls.OpenReader(bytes.NewReader(data), "utf-8")
		if err != nil || f.NumSheets() != 1 {
			return nil, badSheet
		}
		sh := f.GetSheet(0)
		for i := 0; i <= int(sh.MaxRow); i++ {
			r := sh.Row(i)
			if r.IsEmpty() {
				continue
			}
			if r.LastCol() > 128 {
				return nil, badSheet
			}
			row := make([]string, r.LastCol()+1)
			for j := range row {
				row[j] = r.Col(j)
			}
			rows = append(rows, row)
		}
		return rows, nil
	}
	return nil, badSheet
}

func Parse(data []byte, ext string) (entries []Entry, err error) {
	// Legacy spreadsheet decoders can panic on malformed BIFF records.
	defer func() {
		if recover() != nil {
			entries = nil
			err = badSheet
		}
	}()
	rows, err := sheet(data, ext)
	if err != nil || len(rows) < 2 || len(rows) > 50001 {
		return nil, badSheet
	}
	var indices []int
	for _, pair := range [][2]string{{"学号", "student_id"}, {"姓名", "name"}, {"年级", "grade_label"}} {
		found := -1
		for i, v := range rows[0] {
			v = strings.TrimSpace(v)
			if v == pair[0] || v == pair[1] {
				if found != -1 {
					return nil, badSheet
				}
				found = i
			}
		}
		if found < 0 {
			return nil, badSheet
		}
		indices = append(indices, found)
	}
	seen := map[string]bool{}
	for i, row := range rows[1:] {
		if strings.TrimSpace(strings.Join(row, "")) == "" {
			continue
		}
		if len(row) <= slices.Max(indices) {
			return nil, badSheet
		}
		e := Entry{StudentID: strings.TrimSpace(row[indices[0]]), Name: strings.TrimSpace(row[indices[1]]), Label: strings.TrimSpace(row[indices[2]]), Status: "current"}
		if e.normalize() != nil || seen[e.StudentID] {
			return nil, invalidRow(i + 2)
		}
		seen[e.StudentID] = true
		entries = append(entries, e)
	}
	if len(entries) == 0 {
		return nil, badSheet
	}
	return entries, nil
}

const rosterSQL = `SELECT r.student_id,r.name,r.grade_label,r.grade,r.division,r.roster_status,r.id::text,
 coalesce(s.account_id::text,''),coalesce(a.privilege,''),r.revision,coalesce(r.import_id,0),r.manual FROM roster_entries r
 LEFT JOIN student_profiles s USING(student_id) LEFT JOIN accounts a ON a.sub=s.account_id `

func roster(ctx context.Context, db store.DBTX, filter string, params ...any) ([]Row, error) {
	rows, err := db.Query(ctx, rosterSQL+filter, params...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Row])
}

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

func version(rows []Row) string { data, _ := json.Marshal(rows); return digest(string(data)) }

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

func (s *Service) Preview(ctx context.Context, key string, data []byte, ext string) (p Preview, err error) {
	in, err := Parse(data, ext)
	if err != nil {
		return p, err
	}
	err = s.manage(ctx, key, func(t *change) error {
		old, err := roster(ctx, t.Tx, "ORDER BY r.student_id")
		if err != nil {
			return err
		}
		p = compare(old, in)
		p.Owner = t.actor
		p.Format = ext
		p.Size = len(data)
		return nil
	})
	return
}

func (s *Service) Edit(ctx context.Context, key string, e Entry, revision int64, reason string) error {
	if err := e.normalize(); err != nil || reason == "" {
		return invalid
	}
	return s.manage(ctx, key, func(t *change) error {
		rows, err := roster(ctx, t.Tx, "WHERE r.student_id=$1", e.StudentID)
		if err != nil {
			return err
		}
		var old Row
		if len(rows) > 0 {
			old = rows[0]
		}
		if revision != old.Revision {
			return stale
		}
		return t.saveRow(old, e, nil, reason)
	})
}

func (s *Service) Import(ctx context.Context, key string, p Preview, choice map[string]string) error {
	return s.manage(ctx, key, func(t *change) error {
		if t.actor != p.Owner {
			return denied
		}
		rows, err := roster(ctx, t.Tx, "ORDER BY r.student_id")
		if err != nil {
			return err
		}
		if version(rows) != p.Version {
			return stale
		}
		for _, d := range p.Changes {
			if d.Conflict && choice[d.Old.ID] != "keep" && choice[d.Old.ID] != "take" {
				return problem("errors.conflict")
			}
		}
		var batch int64
		err = t.row("INSERT INTO roster_imports(actor,format,file_bytes,stats) VALUES($1,$2,$3,$4) RETURNING id", t.actor, p.Format, p.Size, p.Stats).Scan(&batch)
		if err != nil {
			return err
		}
		for _, d := range p.Changes {
			if d.Conflict {
				keep := choice[d.Old.ID] == "keep"
				if err = t.exec("INSERT INTO roster_decisions VALUES($1,$2,$3)", batch, d.Old.ID, keep); err != nil {
					return err
				}
				if keep {
					continue
				}
			}
			if err = t.saveRow(d.Old, d.Next, batch, ""); err != nil {
				return err
			}
		}
		// Advance the snapshot marker on unchanged rows too. Keep manual
		// overrides tied to the last snapshot they actually adopted.
		if err := t.exec("UPDATE roster_entries SET import_id=$1 WHERE NOT manual AND import_id IS DISTINCT FROM $1", batch); err != nil {
			return err
		}
		return t.audit(fmt.Sprint(batch), "roster.import", "")
	})
}

func (t *change) saveRow(old Row, e Entry, batch any, reason string) error {
	var id string
	err := t.row(`INSERT INTO roster_entries(student_id,name,grade_label,grade,division,roster_status,manual,import_id)
 VALUES ($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT(student_id) DO UPDATE SET
 name=$2,grade_label=$3,grade=$4,division=$5,roster_status=$6,manual=$7,import_id=coalesce($8,roster_entries.import_id),
 revision=roster_entries.revision+1,updated_at=now() RETURNING id::text`,
		e.StudentID, e.Name, e.Label, e.Grade, e.Division, e.Status, batch == nil, batch).Scan(&id)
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
		if err = t.bind(old.Sub, e); err != nil {
			return err
		}
		if err = t.audit(old.Sub, "roster.sync", "", fields...); err != nil {
			return err
		}
	}
	action := "roster.manual"
	if batch != nil {
		action = "roster.snapshot"
	}
	return t.audit(id, action, reason, fields...)
}
