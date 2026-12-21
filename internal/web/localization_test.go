package web

import (
	"bytes"
	"regexp"
	"strings"
	"testing"

	"bndspace-auth/internal/accounts"
	"bndspace-auth/internal/i18n"
	"bndspace-auth/internal/oauth"
	"bndspace-auth/internal/problem"
)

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
