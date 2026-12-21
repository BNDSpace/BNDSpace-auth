// Package i18n keeps presentation strings independent of DB and OIDC values.
package i18n

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"strings"

	"golang.org/x/text/language"
)

//go:embed *.json
var assets embed.FS

type Locale string

const Default Locale = "zh-CN"

var Available = []Locale{Default, "en"}
var catalogs = map[Locale]map[string]string{}
var matcher language.Matcher

func init() {
	var tags []language.Tag
	for _, locale := range Available {
		b, err := assets.ReadFile(string(locale) + ".json")
		if err != nil {
			panic(err)
		}
		var messages map[string]string
		if err = json.Unmarshal(b, &messages); err != nil {
			panic(err)
		}
		catalogs[locale] = messages
		tags = append(tags, language.MustParse(string(locale)))
	}
	matcher = language.NewMatcher(tags)
}

// Pick uses the explicit preference first, then weighted Accept-Language tags.
func Pick(preference, header string) Locale {
	if _, ok := catalogs[Locale(preference)]; ok {
		return Locale(preference)
	}
	tags, _, err := language.ParseAcceptLanguage(header)
	if err != nil || len(tags) == 0 {
		return Default
	}
	_, idx, confidence := matcher.Match(tags...)
	if confidence == language.No {
		return Default
	}
	return Available[idx]
}

type localeKey struct{}

func With(ctx context.Context, locale Locale) context.Context {
	return context.WithValue(ctx, localeKey{}, locale)
}

func From(ctx context.Context) Locale {
	if v, ok := ctx.Value(localeKey{}).(Locale); ok {
		return v
	}
	return Default
}

func (l Locale) Text(key string, args ...any) string {
	if key == "" {
		return ""
	}
	msg := catalogs[l][key]
	if msg == "" {
		msg = catalogs[Default][key]
	}
	if msg == "" {
		return key
	}
	if len(args) > 0 {
		return fmt.Sprintf(msg, args...)
	}
	return msg
}

func (l Locale) Enum(v string) string {
	if v == "admin" {
		v = "role.admin"
	}
	return l.Text(v)
}

func Environment(value string) Locale {
	tag, _, _ := strings.Cut(value, ".")
	return Pick("", strings.ReplaceAll(tag, "_", "-"))
}
