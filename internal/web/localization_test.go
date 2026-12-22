package web

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"path"
	"regexp"
	"strings"
	"testing"

	"bndspace-auth/internal/accounts"
	"bndspace-auth/internal/app"
	"bndspace-auth/internal/i18n"
	"bndspace-auth/internal/oauth"
	"bndspace-auth/internal/problem"
)

func TestPageAssets(t *testing.T) {
	handler := New(&app.App{})
	types := map[string]string{".css": "text/css", ".js": "text/javascript", ".svg": "image/svg+xml", ".webp": "image/webp", ".png": "image/png"}
	files, err := assets.ReadDir("static")
	check(t, err)
	for _, f := range files {
		src := "/static/" + f.Name()
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, src, nil))
		want := types[path.Ext(src)]
		if rec.Code != http.StatusOK || rec.Body.Len() == 0 || want == "" || rec.Header().Get("Content-Type") != want {
			t.Errorf("cannot serve %s as %s", src, want)
		}
	}
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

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
	for _, k := range oauth.ScopeNames {
		if i18n.Default.Text(k) == k {
			t.Error(k)
		}
	}
	for locale, tpl := range templates() {
		var b bytes.Buffer
		err := tpl.ExecuteTemplate(&b, "layout", page{"Page": "register", "A": accounts.Account{}, "Identity": "student", "Locale": string(locale)})
		check(t, err)
		if !strings.Contains(b.String(), locale.Text("proof.busy")) || !strings.Contains(b.String(), locale.Text("register.create")) {
			t.Fatal(locale)
		}
		if !strings.Contains(problem.Message(locale, problem.InvalidRow(42)), "42") {
			t.Fatal("missing row argument")
		}
	}
}

func TestAccountHeader(t *testing.T) {
	account := accounts.Account{Sub: "11111111-2222-3333-4444-555555555555", Identity: "staff", Nick: "example"}
	for locale, tpl := range templates() {
		var b bytes.Buffer
		check(t, tpl.ExecuteTemplate(&b, "layout", page{"Page": "account", "A": account, "Locale": string(locale)}))
		html := b.String()
		if strings.Contains(html, account.Sub) || !strings.Contains(html, account.Nick) {
			t.Errorf("%s: profile should show the username without the UUID", locale)
		}
		header, _, _ := strings.Cut(html, "</header>")
		if strings.Contains(header, ">"+locale.Text("logout")+"<") || !strings.Contains(header, "aria-label='"+locale.Text("logout")+"'") {
			t.Errorf("%s: expected a labeled icon-only logout button", locale)
		}
		for _, lang := range i18n.Available {
			option := `name="locale" value="` + string(lang) + `" lang="` + string(lang) + `"`
			if !strings.Contains(header, option) || strings.Contains(header, option+` aria-current="true"`) != (lang == locale) {
				t.Errorf("%s: incorrect language option %s", locale, lang)
			}
		}
	}
}

func TestAuditReference(t *testing.T) {
	const sub = "11111111-2222-3333-4444-555555555555"
	ref := auditRef(sub)
	if ref == "" || strings.Contains(ref, sub) || ref != auditRef(sub) || ref == auditRef("11111111-2222-3333-4444-555555555556") {
		t.Fatal("audit references must be stable and distinguish participants without showing UUIDs")
	}
	if auditRef("ops:local") != "ops:local" {
		t.Fatal("keep non-UUID audit labels readable")
	}
}
