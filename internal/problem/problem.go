// Package problem identifies errors that may be shown to users.
// Unknown errors (including database details) never go into responses.
package problem

import (
	"errors"

	"bndspace-auth/internal/i18n"
	"bndspace-auth/internal/store"
)

type Key string

func (p Key) Error() string { return string(p) }

const (
	Denied      Key = "errors.denied"
	Invalid     Key = "errors.invalid"
	Expired     Key = "errors.expired"
	LastDev     Key = "errors.lastDev"
	MatchFailed Key = "errors.match"
	Stale       Key = "errors.stale"
	Limited     Key = "errors.limited"
	BadSheet    Key = "errors.sheet"
	BadLogin    Key = "errors.login"
	Reauth      Key = "errors.reauth"
	Unavailable Key = "errors.service"
	// Restart means this authorization cannot finish. The user must start
	// again from the application.
	Restart Key = "errors.oauth"
)

type InvalidRow int

func (r InvalidRow) Error() string { return "errors.row" }

func Classify(err error) Key {
	var p Key
	var row InvalidRow
	switch {
	case errors.As(err, &p):
		return p
	case errors.As(err, &row):
		return Key(row.Error())
	case errors.Is(err, store.ErrNotFound):
		return Expired
	case store.IsDuplicate(err):
		return "errors.duplicate"
	default:
		return Unavailable
	}
}

func Message(locale i18n.Locale, err error) string {
	var row InvalidRow
	if errors.As(err, &row) {
		return locale.Text(row.Error(), int(row))
	}
	return locale.Text(Classify(err).Error())
}
