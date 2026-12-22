package store

const PageSize = 100

// Each directory query fetches one extra row. Next is the last visible
// record's exclusive cursor, and stays empty on an exact final page.
type Page[T any] struct {
	Items []T
	Next  string
}

func Paginate[T any](rows []T, cursor func(T) string) Page[T] {
	if len(rows) <= PageSize {
		return Page[T]{Items: rows}
	}
	return Page[T]{Items: rows[:PageSize:PageSize], Next: cursor(rows[PageSize-1])}
}
