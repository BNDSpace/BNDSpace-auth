// Package testsheet builds real spreadsheet fixtures for roster tests.
package testsheet

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/extrame/xls"
	"github.com/xuri/excelize/v2"
)

func XLSX(t testing.TB, rows ...[]string) []byte {
	t.Helper()
	f := excelize.NewFile()
	defer f.Close()
	for i, row := range rows {
		if err := f.SetSheetRow("Sheet1", fmt.Sprintf("A%d", i+1), &row); err != nil {
			t.Fatal(err)
		}
	}
	out, err := f.WriteToBuffer()
	if err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func XLS(t testing.TB, rows ...[]string) []byte {
	t.Helper()
	book := xls.NewWorkBook()
	sheet, err := book.AddSheet("Students")
	if err != nil {
		t.Fatal(err)
	}
	for i, row := range rows {
		for j, value := range row {
			if err := sheet.SetString(i, j, value); err != nil {
				t.Fatal(err)
			}
		}
	}
	var out bytes.Buffer
	if _, err = book.WriteTo(&out); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}
