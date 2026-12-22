package roster

import (
	"testing"

	"bndspace-auth/internal/testsheet"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestRosterFormats(t *testing.T) {
	data := [][]string{{"学号", "姓名", "年级"}, {"00123456", "小北", "北校区初二"}, {"00987654", "小南", "国际部高三Grade12"}}
	for ext, raw := range map[string][]byte{".xlsx": testsheet.XLSX(t, data...), ".xls": testsheet.XLS(t, data...)} {
		t.Run(ext, func(t *testing.T) {
			in, err := Parse(raw, ext)
			check(t, err)
			if len(in) != 2 || in[0].StudentID != "00123456" || in[0].Grade != 8 || in[1].Grade != 12 || in[1].Division != "国际部" {
				t.Fatal(in)
			}
		})
	}
	if _, err := Parse([]byte("学号,姓名,年级\n00123456,小北,初二"), ".csv"); err == nil {
		t.Fatal("CSV accepted")
	}
	for name, rows := range map[string][][]string{
		"empty": nil, "headers": data[:1],
		"short id":      {data[0], {"2345", "王", "初二"}},
		"unknown grade": {data[0], {"00112233", "张", "未知"}},
		"duplicate id":  {data[0], data[1], {"00123456", "重名", "初二"}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse(testsheet.XLSX(t, rows...), ".xlsx"); err == nil {
				t.Fatal("invalid snapshot accepted")
			}
		})
	}
}
