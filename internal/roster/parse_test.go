package roster

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/extrame/xls"
	"github.com/xuri/excelize/v2"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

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
