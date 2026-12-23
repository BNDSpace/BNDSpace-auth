package integration

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"bndspace-auth/internal/accounts"
	"bndspace-auth/internal/problem"
)

// Delay the remote decision until an independent local write has finished.
func TestHydraDecisionsRecheckLocalState(t *testing.T) {
	s, raw, dev := fixture(t)
	ctx, key := t.Context(), accounts.Digest(raw)
	client := newClient()
	waiting := make(chan chan int)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/admin/clients"), r.Method == http.MethodDelete:
			w.WriteHeader(204)
		case r.Method == http.MethodGet:
			fmt.Fprintf(w, `{"client":{"client_id":%q},"subject":%q,"session_id":"sid","login_session_id":"sid","requested_scope":["openid"]}`, client.ID, dev.Sub)
		default:
			response := make(chan int, 1)
			select {
			case waiting <- response:
			case <-r.Context().Done():
				return
			}
			select {
			case status := <-response:
				w.WriteHeader(status)
				w.Write([]byte(`{"redirect_to":"/continue"}`))
			case <-r.Context().Done():
			}
		}
	}))
	defer server.Close()
	s.config.Hydra.Admin = server.URL
	_, err := s.OAuth.SaveClient(ctx, key, client, false)
	check(t, err)

	type result struct {
		next string
		err  error
	}
	decide := func(login bool, status int, during func(context.Context) error) result {
		t.Helper()
		done := make(chan result, 1)
		go func() {
			if login {
				next, _, err := s.OAuth.SSO(ctx, key, "login", true)
				done <- result{next, err}
				return
			}
			_, next, err := s.OAuth.Consent(ctx, key, "consent", "accept")
			done <- result{next, err}
		}()
		select {
		case reply := <-waiting:
			fast, cancel := context.WithTimeout(ctx, time.Second)
			defer cancel()
			var changeErr error
			if during != nil {
				changeErr = during(fast)
			}
			reply <- status
			out := <-done
			check(t, changeErr)
			return out
		case out := <-done:
			t.Fatalf("decision returned before reaching Hydra: %v", out.err)
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for Hydra decision")
		}
		return result{}
	}

	out := decide(true, 200, func(ctx context.Context) error {
		updated := client
		updated.Name = "Renamed"
		_, err := s.OAuth.SaveClient(ctx, key, updated, false)
		return err
	})
	if out.next != "" || !errors.Is(out.err, problem.Reauth) {
		t.Fatalf("login survived client change: %v", out)
	}
	if out = decide(false, 503, nil); out.err == nil || out.next != "" {
		t.Fatal("failed consent returned a redirect")
	}
	overview, err := s.Auth.Overview(ctx, key)
	check(t, err)
	if len(overview.Grants) != 0 {
		t.Fatal("failed consent created an approval")
	}
	if out = decide(false, 200, nil); out.err != nil || out.next != "/continue" {
		t.Fatalf("initial approval: %v", out)
	}
	out = decide(false, 200, func(ctx context.Context) error { return s.OAuth.Revoke(ctx, key, client.ID) })
	if out.next != "" || !errors.Is(out.err, problem.Reauth) {
		t.Fatalf("consent survived concurrent revocation: %v", out)
	}
	overview, err = s.Auth.Overview(ctx, key)
	check(t, err)
	if len(overview.Grants) != 0 {
		t.Fatal("late response recreated the revoked grant")
	}
}
