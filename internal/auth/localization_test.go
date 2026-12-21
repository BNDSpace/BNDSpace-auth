package auth

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"bndspace-auth/internal/i18n"
)

func TestTemplateTranslations(t *testing.T) {
	keys := regexp.MustCompile(`\{\{tr "([^"]+)"`)
	files, err := assets.ReadDir("templates")
	check(t, err)
	for _, f := range files {
		data, err := assets.ReadFile("templates/" + f.Name())
		check(t, err)
		for _, m := range keys.FindAllSubmatch(data, -1) {
			k := string(m[1])
			if i18n.Default.Text(k) == k {
				t.Errorf("missing key %s in %s", k, f.Name())
			}
		}
	}
	for _, k := range scopeNames {
		if i18n.Default.Text(k) == k {
			t.Error(k)
		}
	}
	for locale, tpl := range templates() {
		var b bytes.Buffer
		err := tpl.ExecuteTemplate(&b, "layout", page{"Page": "register", "A": Account{}, "Identity": "student", "Locale": string(locale)})
		check(t, err)
		if !strings.Contains(b.String(), locale.Text("proof.busy")) || !strings.Contains(b.String(), locale.Text("register.create")) {
			t.Fatal(locale)
		}
		if !strings.Contains(SafeMessage(locale, invalidRow(42)), "42") {
			t.Fatal("missing row argument")
		}
	}
}
func TestLanguageSwitch(t *testing.T) {
	s, _, _ := fixture(t)
	h := s.Handler()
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
	check(t, s.SendCode(i18n.With(t.Context(), "en"), "register", random()+"@example.org"))
	if !strings.Contains(body, "verification code") {
		t.Fatal("wrong email language")
	}
}
