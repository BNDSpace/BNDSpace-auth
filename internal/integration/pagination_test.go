package integration

import (
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"testing"

	"bndspace-auth/internal/accounts"
	"bndspace-auth/internal/roster"
	"bndspace-auth/internal/testsheet"
	"bndspace-auth/internal/web"
)

func TestAdminPagination(t *testing.T) {
	s, raw, dev := fixture(t)
	ctx := t.Context()
	handler := web.New(s.App)
	next := regexp.MustCompile(`class="next" href="([^"]+)"`)
	marker := regexp.MustCompile(`<(?:h3|td|code)>(PageItem[0-9]+)`)
	previous := 0
	for _, total := range []int{0, 99, 100, 101, 200} {
		for _, stmt := range []string{
			`INSERT INTO accounts(identity,privilege,nickname,password_hash) SELECT 'student','user','PageItem'||i,'unused' FROM generate_series($1::int,$2::int) i`,
			`INSERT INTO student_profiles(student_id,real_name,grade_label,grade,division,roster_status)
    SELECT lpad(i::text,8,'0'),'PageItem'||i,'初一',7,'本部','current' FROM generate_series($1::int,$2::int) i`,
			`INSERT INTO audit_log(actor,target,action,fields) SELECT 'test','PageItem'||i,'PageItem','{}' FROM generate_series($1::int,$2::int) i`,
		} {
			_, err := s.DB.Exec(ctx, stmt, previous+1, total)
			check(t, err)
		}
		previous = total
		for _, path := range []string{"/admin/roster", "/admin/accounts", "/admin/audit"} {
			query := "?q=PageItem"
			if path == "/admin/roster" {
				query += "&bound=no&grade=7"
			}
			seen := map[string]bool{}
			for {
				req := httptest.NewRequest(http.MethodGet, path+query, nil)
				req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: raw})
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)
				body := rec.Body.String()
				marks := marker.FindAllStringSubmatch(body, -1)
				if rec.Code != 200 || len(marks) != min(100, total-len(seen)) {
					t.Fatalf("%s total %d: status %d rows %d", path, total, rec.Code, len(marks))
				}
				for _, m := range marks {
					if seen[m[1]] {
						t.Fatalf("duplicate %s on %s", m[1], path)
					}
					seen[m[1]] = true
				}
				link := next.FindStringSubmatch(body)
				if (link != nil) != (len(seen) < total) {
					t.Fatalf("wrong next page for %s at %d/%d", path, len(seen), total)
				}
				if link == nil {
					break
				}
				query = html.UnescapeString(link[1])
				u, err := url.Parse(query)
				check(t, err)
				q := u.Query()
				if q.Get("q") != "PageItem" || (path == "/admin/roster" && (q.Get("bound") != "no" || q.Get("grade") != "7")) {
					t.Fatal("lost filters")
				}
			}
		}
	}
	// A changed row beyond the visible page must be compared with the existing
	// profile, and the final omitted row must become alumni.
	data := [][]string{{"学号", "姓名", "年级"}}
	for i := 1; i < 200; i++ {
		grade := "初一"
		if i == 101 {
			grade = "初二"
		}
		data = append(data, []string{fmt.Sprintf("%08d", i), fmt.Sprintf("PageItem%d", i), grade})
	}
	key := accounts.Digest(raw)
	preview, err := s.Roster.Preview(ctx, key, testsheet.XLSX(t, data...), ".xlsx")
	check(t, err)
	if len(preview.Changes) != 2 || preview.Stats["diff.changed"] != 1 || preview.Stats["diff.leaving"] != 1 {
		t.Fatal(preview.Stats)
	}
	check(t, s.Roster.Import(ctx, key, preview.ID, nil))
	for id, grade := range map[string]int{"00000101": 8, "00000200": 7} {
		rows, err := s.Roster.List(ctx, dev, roster.Filter{Search: id})
		check(t, err)
		if len(rows.Items) != 1 || rows.Items[0].Grade != grade || (rows.Items[0].RosterStatus == "alumni") != (id == "00000200") {
			t.Fatal(id)
		}
	}
}
