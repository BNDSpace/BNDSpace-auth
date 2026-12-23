package integration

import (
	"crypto/rand"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"bndspace-auth/internal/web"
)

// Redis is shared between tests, so each one uses its own addresses.
func address() string {
	b := make([]byte, 2)
	rand.Read(b)
	return fmt.Sprintf("203.0.%d.%d", b[0], b[1])
}

func TestAddressLimits(t *testing.T) {
	s, _, _ := fixture(t)
	s.IPLimit = 3
	h := web.New(s.App)
	send := func(method, path, ip string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader("grant_type=unknown"))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.RemoteAddr = "172.18.0.5:1234"
		r.Header.Set("X-Real-IP", ip)
		// Only the address Caddy resolved counts, not what a visitor claims.
		r.Header.Set("X-Forwarded-For", address())
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec
	}
	global := func() int {
		t.Helper()
		n, err := s.config.Redis.Get(t.Context(), "auth:quota:"+s.mac("global")).Int()
		check(t, err)
		return n
	}

	campus := address()
	for i := range 3 {
		if r := send("GET", "/login", campus); r.Code != 200 {
			t.Fatalf("request %d: %d", i, r.Code)
		}
	}
	before := global()
	for range 5 {
		if r := send("GET", "/login", campus); r.Code != 429 {
			t.Fatalf("limit not applied: %d", r.Code)
		}
	}
	// The counter may expire between the two reads, but it must never grow.
	if after, err := s.config.Redis.Get(t.Context(), "auth:quota:"+s.mac("global")).Int(); err == nil && after > before {
		t.Fatal("refused requests used up the site-wide limit")
	}
	if r := send("GET", "/login", address()); r.Code != 200 {
		t.Fatal("another address was limited")
	}

	// Refused API calls have their own count, apart from the pages.
	server := address()
	for i := range 3 {
		if r := send("POST", "/oauth2/token", server); r.Code != 400 {
			t.Fatalf("token request %d: %d", i, r.Code)
		}
	}
	for _, path := range []string{"/oauth2/token", "/userinfo"} {
		r := send("POST", path, server)
		if r.Code != 429 || !strings.Contains(r.Body.String(), "temporarily_unavailable") {
			t.Fatalf("%s: %d %s", path, r.Code, r.Body)
		}
	}
	if r := send("GET", "/login", server); r.Code != 200 {
		t.Fatal("API calls used up the page limit")
	}

	s.IPLimit = 0
	if r := send("GET", "/login", campus); r.Code != http.StatusOK {
		t.Fatal("limit was not turned off")
	}
}
