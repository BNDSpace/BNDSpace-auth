package roster

import (
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"bndspace-auth/internal/problem"
)

func TestPreviewExpires(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &Service{}
		p := s.remember(importPlan{owner: "manager"})
		plan, err := s.preview(p.ID, "manager")
		check(t, err)
		time.Sleep(15 * time.Minute)
		if _, err = s.preview(p.ID, "manager"); !errors.Is(err, problem.Expired) {
			t.Fatal("expired preview is still available")
		}
		if err = s.reservePreview(p.ID, plan); !errors.Is(err, problem.Expired) {
			t.Fatal("expired preview was reserved")
		}
	})
}
