// Package accounts defines the identity and authorization rules shared by all workflows.
package accounts

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/mail"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"bndspace-auth/internal/problem"
	"bndspace-auth/internal/store"
)

type Account store.AccountView

func (a Account) Eligible() bool {
	return a.Status == "normal" && a.Agreed && (a.Identity == "staff" || a.StudentID != "")
}

func (a Account) Manager() bool {
	return a.Eligible() && (a.Privilege == "admin" || a.Privilege == "dev")
}

func (a Account) Manages(b Account) bool {
	return a.Manager() && (a.Privilege == "dev" || b.Privilege == "user")
}

func (a Account) Developer() bool { return a.Manager() && a.Privilege == "dev" }

func Random() string           { return rand.Text() + rand.Text() }
func Digest(raw string) string { v := sha256.Sum256([]byte(raw)); return hex.EncodeToString(v[:]) }

var StudentNumber = regexp.MustCompile(`^[0-9]{8}$`)
var nicknamePattern = regexp.MustCompile(`^[\p{Han}a-zA-Z0-9_-]{3,32}$`)

func ValidNickname(n string) bool {
	return nicknamePattern.MatchString(n) && !StudentNumber.MatchString(n) && !slices.Contains([]string{"admin", "root", "dev", "system", "bndspace"}, strings.ToLower(n))
}

func ValidName(n string) bool {
	return strings.TrimSpace(n) != "" && utf8.RuneCountInString(n) <= 100 && !strings.ContainsAny(n, "\r\n\x00")
}

func ValidEmail(v string) bool {
	a, err := mail.ParseAddress(v)
	return len(v) <= 254 && err == nil && a.Address == v && !strings.ContainsAny(v, "\r\n")
}

type Directory struct{ db *store.Database }

func New(db *store.Database) *Directory { return &Directory{db: db} }

func IsMissing(err error) bool { return errors.Is(err, store.ErrNotFound) }

func (d *Directory) Session(ctx context.Context, key string) (Account, error) {
	row, err := d.db.Session(ctx, versions(), key)
	return Account(row), err
}

func Authorized(ctx context.Context, q *store.Queries, sub, client, ref string, scopes []string) (Account, error) {
	row, err := q.AuthorizedAccount(ctx, versions(), sub, client, ref, scopes)
	if err != nil {
		return Account{}, err
	}
	a := Account(row)
	if !a.Eligible() {
		return Account{}, problem.Denied
	}
	return a, nil
}

func (d *Directory) List(ctx context.Context, viewer Account, filter, after string) (store.Page[store.AccountView], error) {
	if !viewer.Manager() {
		return store.Page[store.AccountView]{}, problem.Denied
	}
	result, err := d.db.ListAccounts(ctx, versions(), viewer.Developer(), filter, after)
	if err != nil {
		return store.Page[store.AccountView]{}, err
	}
	return store.Paginate(result, func(r store.AccountView) string { return r.Sub }), nil
}
