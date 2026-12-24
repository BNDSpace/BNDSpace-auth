package integration

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"bndspace-auth/internal/accounts"
	"bndspace-auth/internal/store"
	"bndspace-auth/internal/web"
)

// hydraStub issues "access:<sub>" and "refresh:<sub>" for each account. A
// refresh token works once, as in Hydra.
type hydraStub struct {
	client   string
	refs     map[string]string
	spent    map[string]bool
	inspect  func(token string) int // Answers {} with this status unless it is 0.
	exchange func() (int, string)   // Overrides the token response.
	onRotate func()
	handler  http.Handler
}

func stubHydra(t *testing.T, s *testApp, raw string, users ...accounts.Account) *hydraStub {
	t.Helper()
	ctx := t.Context()
	c := newClient()
	c.Scopes = []string{"openid", "offline_access"}
	h := &hydraStub{client: c.ID, refs: map[string]string{}, spent: map[string]bool{}, handler: web.New(s.App)}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/admin/clients":
			w.WriteHeader(http.StatusCreated)
		case "/admin/oauth2/introspect":
			token := r.FormValue("token")
			if h.inspect != nil {
				if status := h.inspect(token); status != 0 {
					w.WriteHeader(status)
					fmt.Fprint(w, "{}")
					return
				}
			}
			use, sub, _ := strings.Cut(token, ":")
			fmt.Fprintf(w, `{"active":%t,"sub":%q,"client_id":%q,"scope":"openid offline_access","token_use":%q,"ext":{"grant_ref":%q}}`,
				!h.spent[token], sub, h.client, use+"_token", h.refs[sub])
		case "/oauth2/token":
			if h.exchange != nil {
				status, body := h.exchange()
				w.WriteHeader(status)
				fmt.Fprint(w, body)
				return
			}
			token := r.FormValue("refresh_token")
			h.spent[token] = true
			if h.onRotate != nil {
				h.onRotate()
			}
			_, sub, _ := strings.Cut(token, ":")
			fmt.Fprintf(w, `{"access_token":"access:%s","refresh_token":"replacement:%s"}`, sub, sub)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	s.config.Hydra.Admin, s.config.Hydra.Public = server.URL, server.URL
	_, err := s.OAuth.SaveClient(ctx, accounts.Digest(raw), c, false)
	check(t, err)
	q := store.New(s.DB)
	for _, u := range users {
		ref, err := q.NewGrantRef(ctx)
		check(t, err)
		h.refs[u.Sub] = ref
		check(t, q.SaveGrant(ctx, store.SaveGrantParams{
			Sub: u.Sub, ClientID: c.ID, Ref: ref, Scopes: c.Scopes, Approved: c.Scopes, OfflineApproved: c.Scopes,
		}))
	}
	return h
}

func (h *hydraStub) userInfo(sub string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", "/userinfo", nil)
	r.Header.Set("Authorization", "Bearer access:"+sub)
	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, r)
	return rec
}

func (h *hydraStub) token(f url.Values) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "/oauth2/token", strings.NewReader(f.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, r)
	return rec
}

func (h *hydraStub) refresh(sub string) *httptest.ResponseRecorder {
	return h.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"refresh:" + sub}})
}

const (
	unused      = `{"error":"temporarily_unavailable"}`
	maybeUsed   = `{"error":"temporarily_unavailable","error_description":"The code or refresh token may already have been used."}`
	invalidated = `{"error":"invalid_grant"}`
)

func expect(t *testing.T, r *httptest.ResponseRecorder, status int, body string) {
	t.Helper()
	if got := strings.TrimSpace(r.Body.String()); r.Code != status || got != body {
		t.Fatalf("expected %d %s, got %d %s", status, body, r.Code, got)
	}
}

func TestRefreshOutages(t *testing.T) {
	s, raw, dev := fixture(t)
	h := stubHydra(t, s, raw, dev)

	// Before the exchange, the token is untouched and a retry succeeds.
	h.inspect = func(string) int { return 503 }
	expect(t, h.refresh(dev.Sub), 503, unused)
	h.inspect = nil
	if r := h.refresh(dev.Sub); r.Code != 200 {
		t.Fatalf("retry with an unused token: %d %s", r.Code, r.Body)
	}

	// After rotation the replacement is withheld, and a retry reports the loss.
	clear(h.spent)
	h.inspect = func(token string) int {
		if strings.HasPrefix(token, "access:") {
			return 503
		}
		return 0
	}
	expect(t, h.refresh(dev.Sub), 503, maybeUsed)
	h.inspect = nil
	expect(t, h.refresh(dev.Sub), 400, invalidated)

	// An inspection without a verdict is an outage too, not a refusal.
	clear(h.spent)
	h.inspect = func(token string) int {
		if strings.HasPrefix(token, "access:") {
			return 200
		}
		return 0
	}
	expect(t, h.refresh(dev.Sub), 503, maybeUsed)
	h.inspect = nil

	// The database can also fail between rotation and the last check. Only the
	// refresh holds a lock on this schema's clients.
	clear(h.spent)
	h.onRotate = func() {
		var killed int
		err := s.DB.QueryRow(t.Context(), `SELECT count(pg_terminate_backend(pid)) FROM pg_locks
			WHERE relation='clients'::regclass AND pid<>pg_backend_pid()`).Scan(&killed)
		if err != nil || killed == 0 {
			t.Errorf("connection was not cut: %d %v", killed, err)
		}
	}
	expect(t, h.refresh(dev.Sub), 503, maybeUsed)
	h.onRotate = nil
	expect(t, h.refresh(dev.Sub), 400, invalidated)
}

func TestTokenEndpointResponses(t *testing.T) {
	s, raw, dev := fixture(t)
	h := stubHydra(t, s, raw, dev)
	for _, v := range []struct {
		status, want int
		body, answer string
	}{
		{500, 503, `{"error":"server_error"}`, maybeUsed},
		{502, 503, `<html>Bad Gateway</html>`, maybeUsed},
		{404, 503, `404 page not found`, maybeUsed},
		{429, 503, `{"error":"temporarily_unavailable"}`, maybeUsed},
		{200, 503, `{}`, maybeUsed},
		{200, 503, `{"access_token":`, maybeUsed},
		{400, 400, `{"error":"invalid_grant","error_description":"expired"}`, `{"error":"invalid_grant","error_description":"expired"}`},
		{401, 401, `{"error":"invalid_client"}`, `{"error":"invalid_client"}`},
	} {
		h.exchange = func() (int, string) { return v.status, v.body }
		t.Run(fmt.Sprintf("%d %s", v.status, v.body), func(t *testing.T) {
			expect(t, h.refresh(dev.Sub), v.want, v.answer)
			code := url.Values{"grant_type": {"authorization_code"}, "code": {"code"}, "code_verifier": {"verifier"}}
			expect(t, h.token(code), v.want, v.answer)
		})
	}
}

func TestRefreshNeedsReplacement(t *testing.T) {
	s, raw, dev := fixture(t)
	h := stubHydra(t, s, raw, dev)
	h.exchange = func() (int, string) { return 200, `{"access_token":"access:` + dev.Sub + `"}` }
	expect(t, h.refresh(dev.Sub), 503, maybeUsed)
}
