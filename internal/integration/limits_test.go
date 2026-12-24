package integration

import (
	"crypto/rand"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"bndspace-auth/internal/accounts"
	"bndspace-auth/internal/auth"
	"bndspace-auth/internal/problem"
	"bndspace-auth/internal/web"
)

// Each visitor in a test needs an address of their own.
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
	// Keep one window open for the whole test, so the count can be compared.
	check(t, s.config.Redis.Set(t.Context(), "auth:quota:"+s.mac("global"), 0, time.Hour).Err())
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
	if global() != before {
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

// Leave one request in a window that cannot expire during the test.
func lastSlot(t *testing.T, s *testApp, key string, limit int) {
	t.Helper()
	check(t, s.config.Redis.Set(t.Context(), "auth:quota:"+s.mac(key), limit-1, time.Hour).Err())
}

func TestSiteLimit(t *testing.T) {
	s, raw, dev := fixture(t)
	h := stubHydra(t, s, raw, dev)
	for path, send := range map[string]func(string) *httptest.ResponseRecorder{"/userinfo": h.userInfo, "/oauth2/token": h.refresh} {
		lastSlot(t, s, "global", auth.GlobalLimit)
		if r := send(dev.Sub); r.Code != 200 {
			t.Fatalf("%s: last allowed request: %d %s", path, r.Code, r.Body)
		}
		expect(t, send(dev.Sub), 429, unused)
	}
}

func TestLimitedCallsLeaveSharedSlots(t *testing.T) {
	s, raw, dev := fixture(t)
	other, _ := invite(t, s, accounts.Digest(raw), "staff", "user")
	h := stubHydra(t, s, raw, dev, other)
	app := "app:" + h.client
	lastSlot(t, s, "global", auth.GlobalLimit)
	lastSlot(t, s, app, auth.GlobalLimit/2)
	check(t, s.config.Redis.Set(t.Context(), "auth:quota:"+s.mac(app+":"+dev.Sub), 120, time.Hour).Err())

	// A limited user takes neither the application's last slot nor the site's.
	for range 5 {
		expect(t, h.userInfo(dev.Sub), 429, unused)
	}
	if r := h.userInfo(other.Sub); r.Code != 200 {
		t.Fatalf("another user could not use the last slot: %d %s", r.Code, r.Body)
	}

	// Neither does a limited application.
	lastSlot(t, s, "global", auth.GlobalLimit)
	for range 5 {
		expect(t, h.userInfo(other.Sub), 429, unused)
	}
	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, httptest.NewRequest("GET", "/login", nil))
	if rec.Code != 200 {
		t.Fatalf("a limited application used up the site-wide limit: %d", rec.Code)
	}
}

func TestLateRefund(t *testing.T) {
	s, _, _ := fixture(t)
	ctx := t.Context()
	late, err := s.Auth.Charge(ctx, "window", 1, time.Second)
	check(t, err)
	time.Sleep(1100 * time.Millisecond)
	refund, err := s.Auth.Charge(ctx, "window", 1, time.Hour)
	check(t, err)
	late()
	if err := s.Auth.Quota(ctx, "window", 1, time.Hour); err != problem.Limited {
		t.Fatalf("a refund from an expired window freed a slot: %v", err)
	}
	// That refused request counted too, so two refunds free the slot.
	refund()
	refund()
	check(t, s.Auth.Quota(ctx, "window", 1, time.Hour))
}
