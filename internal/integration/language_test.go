package integration

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"bndspace-auth/internal/accounts"
	"bndspace-auth/internal/auth"
	"bndspace-auth/internal/i18n"
	"bndspace-auth/internal/web"
)

func TestLocalizedRouteErrors(t *testing.T) {
	s, _, _ := fixture(t)
	h := web.New(s.App)
	for _, tc := range []struct {
		method, path string
		status       int
		message      string
	}{
		{http.MethodGet, "/missing", http.StatusNotFound, "errors.notFound"},
		{http.MethodPut, "/login", http.StatusMethodNotAllowed, "errors.invalidRequest"},
		{http.MethodGet, "/logout", http.StatusMethodNotAllowed, "errors.invalidRequest"},
		{http.MethodGet, "/update", http.StatusMethodNotAllowed, "errors.invalidRequest"},
		{http.MethodGet, "/rebind", http.StatusMethodNotAllowed, "errors.invalidRequest"},
		{http.MethodGet, "/revoke", http.StatusMethodNotAllowed, "errors.invalidRequest"},
	} {
		for _, locale := range i18n.Available {
			req := httptest.NewRequest(tc.method, tc.path, nil)
			req.Header.Set("Accept-Language", string(locale))
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tc.status || !strings.Contains(rec.Body.String(), locale.Text(tc.message)) {
				t.Errorf("%s %s (%s): got %d, want %d with %q", tc.method, tc.path, locale, rec.Code, tc.status, locale.Text(tc.message))
			}
		}
	}
}

func TestLanguageSwitch(t *testing.T) {
	s, raw, _ := fixture(t)
	h := web.New(s.App)
	req := httptest.NewRequest("GET", "/register", nil)
	req.Header.Set("Accept-Language", "en-GB")
	page := httptest.NewRecorder()
	h.ServeHTTP(page, req)
	if !strings.Contains(page.Body.String(), "Student registration") || page.Header().Get("Content-Language") != "en" {
		t.Fatal("browser language ignored")
	}
	// A no-referrer document can submit a native form with a null Origin.
	if page.Header().Get("Referrer-Policy") != "strict-origin" {
		t.Fatal("preserve Origin without disclosing the request path")
	}
	csrf := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(page.Body.String())[1]
	pref := url.Values{"csrf": {csrf}, "locale": {"zh-CN"}, "next": {"/register"}}
	post := httptest.NewRequest(http.MethodPost, "/language", strings.NewReader(pref.Encode()))
	post.Header.Set("Origin", s.Origin)
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(page.Result().Cookies()[0])
	switchPage := httptest.NewRecorder()
	h.ServeHTTP(switchPage, post)
	if switchPage.Code != 303 || switchPage.Header().Get("Location") != s.Origin+"/register" {
		t.Fatalf("language switch failed: %d", switchPage.Code)
	}
	req.AddCookie(switchPage.Result().Cookies()[0])
	zh := httptest.NewRecorder()
	h.ServeHTTP(zh, req)
	if !strings.Contains(zh.Body.String(), "学生注册") || zh.Header().Get("Content-Language") != "zh-CN" {
		t.Fatal("preference did not override browser language")
	}
	var body string
	s.Send = func(_ string, text string) error { body = text; return nil }
	check(t, s.Auth.SendCode(i18n.With(t.Context(), "en"), accounts.Digest(raw), auth.CodeRequest{Purpose: "email", Email: accounts.Random() + "@example.org"}))
	if !strings.Contains(body, "verification code") {
		t.Fatal("wrong email language")
	}
}
