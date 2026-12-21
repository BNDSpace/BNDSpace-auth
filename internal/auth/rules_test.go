package auth

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/extrame/xls"
	"github.com/xuri/excelize/v2"
)

func TestRosterFormats(t *testing.T) {
	data := [][]string{{"学号", "姓名", "年级"}, {"00123456", "小北", "北校区初二"}, {"00987654", "小南", "国际部高三Grade12"}}
	old := xls.NewWorkBook()
	sh, err := old.AddSheet("学生")
	check(t, err)
	f := excelize.NewFile()
	defer f.Close()
	var b bytes.Buffer
	for i, row := range data {
		check(t, f.SetSheetRow("Sheet1", fmt.Sprintf("A%d", i+1), &row))
		for j, v := range row {
			check(t, sh.SetString(i, j, v))
		}
		b.WriteString(strings.Join(row, ",") + "\n")
	}
	modern, err := f.WriteToBuffer()
	check(t, err)
	var legacy bytes.Buffer
	_, err = old.WriteTo(&legacy)
	check(t, err)
	for ext, raw := range map[string][]byte{".xlsx": modern.Bytes(), ".xls": legacy.Bytes(), ".csv": b.Bytes()} {
		t.Run(ext, func(t *testing.T) {
			in, err := Parse(raw, ext)
			check(t, err)
			if len(in) != 2 || in[0].StudentID != "00123456" || in[0].Grade != 8 || in[1].Grade != 12 || in[1].Division != "国际部" {
				t.Fatal(in)
			}
		})
	}
	for _, bad := range []string{"", "学号,姓名,年级\n", "学号,姓名,年级\n2345,王,初二", "学号,姓名,年级\n00112233,张,未知", b.String() + "00123456,重名,初二"} {
		if _, err = Parse([]byte(bad), ".csv"); err == nil {
			t.Fatal("invalid snapshot accepted")
		}
	}
}

func TestClaimsAndConsent(t *testing.T) {
	a := Account{Role: "dev", Sub: "123", Identity: "student", StudentID: "01234567", Enrollment: "alumni", Name: "真名", Agreed: true, Status: "normal"}
	if !a.manager() {
		t.Fatal("alumni dev should retain privileges")
	}
	info := claims(a, []string{"enrollment"})
	if len(info) != 2 || info["roster_status"] != "alumni" {
		t.Fatal(info)
	}
	a.StudentID = ""
	if a.manager() {
		t.Fatal("unbound dev allowed")
	}
	a.Identity = "staff"
	if len(claims(a, []string{"student_id", "education", "enrollment", "privilege"})) != 1 {
		t.Fatal("staff student claims")
	}
	private := []string{"openid", "real_name", "student_id"}
	offline := append(slices.Clone(private), "offline_access")
	if needsConsent(true, Grant{}, private, nil) || !needsConsent(true, Grant{}, offline, nil) {
		t.Fatal("trusted scopes")
	}
	g := Grant{Approved: offline, Offline: offline}
	if needsConsent(false, g, offline, nil) || !needsConsent(true, g, append(offline, "email"), nil) || !needsConsent(true, g, offline, []string{"consent"}) {
		t.Fatal("reconsent")
	}
}

func TestCredentials(t *testing.T) {
	if validNick("root") || validNick("12345678") || validNick("alias@test.net") || !validNick("七班_12") {
		t.Fatal("nickname")
	}
	if _, err := passwordHash("short"); err == nil {
		t.Fatal("short password")
	}
	h, err := passwordHash("合格密码八个汉字")
	check(t, err)
	if !matches(h, "合格密码八个汉字") || matches(h, "wrong") || matches("invalid", "wrong") {
		t.Fatal("password verification")
	}
}
