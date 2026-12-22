package i18n

import (
	"reflect"
	"regexp"
	"testing"
)

func TestMessageCatalogs(t *testing.T) {
	pattern := regexp.MustCompile("%[sd]")
	for _, locale := range Available {
		if len(catalogs[locale]) != len(catalogs[Default]) {
			t.Errorf("%s: catalog sizes differ", locale)
		}
		for key, base := range catalogs[Default] {
			value := catalogs[locale][key]
			if value == "" || !reflect.DeepEqual(pattern.FindAllString(value, -1), pattern.FindAllString(base, -1)) {
				t.Errorf("%s: missing or incompatible %s", locale, key)
			}
		}
	}
}

func TestLanguageChoice(t *testing.T) {
	cases := []struct {
		cookie, header string
		want           Locale
	}{
		{"", "", Default}, {"", "zh-Hans", Default}, {"", "en-GB", "en"}, {"en", "zh-CN", "en"},
		{"zh-CN", "en", Default}, {"invalid", "fr, en;q=0.8", "en"}, {"", "fr", Default},
	}
	for _, c := range cases {
		if got := Pick(c.cookie, c.header); got != c.want {
			t.Errorf("Pick(%q,%q)=%s", c.cookie, c.header, got)
		}
	}
	if Environment("en_US.UTF-8") != "en" {
		t.Fatal("invitation email locale")
	}
}
