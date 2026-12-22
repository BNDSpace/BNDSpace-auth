package admin

import (
	"context"
	"strconv"

	"bndspace-auth/internal/accounts"
	"bndspace-auth/internal/problem"
	"bndspace-auth/internal/store"
)

func (s *Service) Audit(ctx context.Context, viewer accounts.Account, filter string, before int64) (store.Page[store.GetAuditRow], error) {
	if !viewer.Manager() {
		return store.Page[store.GetAuditRow]{}, problem.Denied
	}
	result, err := s.db.GetAudit(ctx, store.GetAuditParams{Filter: filter, BeforeID: before, PageSize: store.PageSize + 1})
	if err != nil {
		return store.Page[store.GetAuditRow]{}, err
	}
	return store.Paginate(result, func(r store.GetAuditRow) string { return strconv.FormatInt(r.ID, 10) }), nil
}

func (s *Service) Registration(ctx context.Context, viewer accounts.Account) (string, error) {
	if !viewer.Developer() {
		return "", problem.Denied
	}
	return s.db.GetRegistration(ctx)
}

func (s *Service) SetRegistration(ctx context.Context, key, mode string) error {
	if mode != "open" && mode != "closed" {
		return problem.Invalid
	}
	return s.directory.Manage(ctx, key, func(t *accounts.Change) error {
		if !t.User.Developer() {
			return problem.Denied
		}
		if err := t.Q.SetRegistration(ctx, mode); err != nil {
			return err
		}
		return t.Audit("registration", "settings", mode)
	})
}
