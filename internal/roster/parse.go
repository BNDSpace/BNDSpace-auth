package roster

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"bndspace-auth/internal/accounts"
	"bndspace-auth/internal/problem"

	"github.com/extrame/xls"
	"github.com/xuri/excelize/v2"
)

type Entry struct {
	StudentID, RealName, Label string
	Grade                      int
	Division, RosterStatus     string
}
type Row struct {
	Entry
	ID, Sub, Privilege string
	Revision, ImportID int64
	Manual             bool
}

var Grades = func() map[string]int {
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
	e.Grade = Grades[e.Label]
	if !accounts.StudentNumber.MatchString(e.StudentID) || !accounts.ValidName(e.RealName) || e.Grade == 0 || (e.RosterStatus != "current" && e.RosterStatus != "alumni") {
		return problem.Invalid
	}
	e.Division = "本部"
	for _, d := range []string{"北校区", "直升", "国际部"} {
		if strings.HasPrefix(e.Label, d) {
			e.Division = d
		}
	}
	return nil
}

func sheet(data []byte, ext string) (rows [][]string, err error) {
	switch ext {
	case ".csv":
		if !utf8.Valid(data) {
			return nil, problem.BadSheet
		}
		return csv.NewReader(bytes.NewReader(bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf}))).ReadAll()
	case ".xlsx":
		f, err := excelize.OpenReader(bytes.NewReader(data), excelize.Options{UnzipSizeLimit: 64 << 20, UnzipXMLSizeLimit: 8 << 20})
		if err != nil {
			return nil, err
		}
		defer f.Close()
		if f.SheetCount != 1 {
			return nil, problem.BadSheet
		}
		return f.GetRows(f.GetSheetList()[0])
	case ".xls":
		f, err := xls.OpenReader(bytes.NewReader(data), "utf-8")
		if err != nil || f.NumSheets() != 1 {
			return nil, problem.BadSheet
		}
		sh := f.GetSheet(0)
		for i := 0; i <= int(sh.MaxRow); i++ {
			r := sh.Row(i)
			if r.IsEmpty() {
				continue
			}
			if r.LastCol() > 128 {
				return nil, problem.BadSheet
			}
			row := make([]string, r.LastCol()+1)
			for j := range row {
				row[j] = r.Col(j)
			}
			rows = append(rows, row)
		}
		return rows, nil
	}
	return nil, problem.BadSheet
}

func Parse(data []byte, ext string) (entries []Entry, err error) {
	// Legacy spreadsheet decoders can panic on malformed BIFF records.
	defer func() {
		if recover() != nil {
			entries = nil
			err = problem.BadSheet
		}
	}()
	rows, err := sheet(data, ext)
	if err != nil || len(rows) < 2 || len(rows) > 50001 {
		return nil, problem.BadSheet
	}
	var indices []int
	for _, pair := range [][2]string{{"学号", "student_id"}, {"姓名", "name"}, {"年级", "grade_label"}} {
		found := -1
		for i, v := range rows[0] {
			v = strings.TrimSpace(v)
			if v == pair[0] || v == pair[1] {
				if found != -1 {
					return nil, problem.BadSheet
				}
				found = i
			}
		}
		if found < 0 {
			return nil, problem.BadSheet
		}
		indices = append(indices, found)
	}
	seen := map[string]bool{}
	for i, row := range rows[1:] {
		if strings.TrimSpace(strings.Join(row, "")) == "" {
			continue
		}
		if len(row) <= slices.Max(indices) {
			return nil, problem.BadSheet
		}
		e := Entry{StudentID: strings.TrimSpace(row[indices[0]]), RealName: strings.TrimSpace(row[indices[1]]), Label: strings.TrimSpace(row[indices[2]]), RosterStatus: "current"}
		if e.normalize() != nil || seen[e.StudentID] {
			return nil, problem.InvalidRow(i + 2)
		}
		seen[e.StudentID] = true
		entries = append(entries, e)
	}
	if len(entries) == 0 {
		return nil, problem.BadSheet
	}
	return entries, nil
}
