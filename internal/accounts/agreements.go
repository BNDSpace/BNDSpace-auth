package accounts

import (
	"context"

	"bndspace-auth/internal/store"
)

const (
	PrivacyVersion = "draft-1"
	TermsVersion   = "draft-1"
)

func versions() store.Versions { return store.Versions{Privacy: PrivacyVersion, Terms: TermsVersion} }

func Accepted(age, privacy, terms string) bool {
	return age == "yes" && privacy == PrivacyVersion && terms == TermsVersion
}

func (t *Change) AcceptAgreements(sub string) error {
	return t.Q.AcceptAgreements(t.ctx, store.AcceptAgreementsParams{Sub: sub, Privacy: PrivacyVersion, Terms: TermsVersion})
}

func (d *Directory) AcceptAgreements(ctx context.Context, key string) error {
	return d.Write(ctx, key, func(t *Change) error { return t.AcceptAgreements(t.Actor) })
}
