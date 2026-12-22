package web

import (
	"bytes"
	"crypto/hmac"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"bndspace-auth/internal/accounts"
	"bndspace-auth/internal/app"
	"bndspace-auth/internal/i18n"
	"bndspace-auth/internal/oauth"
	"bndspace-auth/internal/problem"

	"github.com/labstack/echo/v5"
)

//go:embed templates/* static/*
var assets embed.FS

type web struct {
	*app.App
	pages map[i18n.Locale]*template.Template
}
type page map[string]any

func templates() map[i18n.Locale]*template.Template {
	pages := make(map[i18n.Locale]*template.Template)
	for _, locale := range i18n.Available {
		funcs := template.FuncMap{
			"tr": locale.Text, "enum": locale.Enum, "scope": func(k string) string { return locale.Text(oauth.ScopeNames[k]) },
			"contains": slices.Contains[[]string, string], "join": strings.Join,
			"date": func(v time.Time) string { return v.UTC().Format("2006-01-02 15:04 UTC") },
		}
		pages[locale] = template.Must(template.New("pages").Funcs(funcs).ParseFS(assets, "templates/*.html"))
	}
	return pages
}

func New(s *app.App) http.Handler {
	w := &web{App: s, pages: templates()}
	e := echo.New()
	e.IPExtractor = echo.ExtractIPFromXFFHeader()
	e.HTTPErrorHandler = func(c *echo.Context, err error) {
		if resp, _ := echo.UnwrapResponse(c.Response()); resp != nil && resp.Committed {
			return
		}
		status := echo.StatusCode(err)
		locale := i18n.From(c.Request().Context())
		msg := problem.Message(locale, err)
		switch {
		case status != 0:
			msg = locale.Text("errors.invalidRequest")
			if status == 404 {
				msg = locale.Text("errors.notFound")
			}
		case errors.Is(err, problem.Denied):
			status = 403
		case errors.Is(err, problem.Limited):
			status = 429
		case problem.Classify(err) == problem.Unavailable:
			status = 503
			slog.Warn("Request failed", "route", c.Path(), "type", fmt.Sprintf("%T", err))
		default:
			status = http.StatusBadRequest
		}
		if c.Path() == "/oauth2/token" {
			c.JSON(status, page{"error": "temporarily_unavailable"})
			return
		}
		if c.Path() == "/code" {
			c.JSON(status, page{"message": msg})
			return
		}
		if err = w.render(c, status, "error", page{"Message": msg}); err != nil {
			c.String(500, locale.Text("errors.render"))
		}
	}
	e.Use(w.protect)
	e.POST("/language", func(c *echo.Context) error {
		f := c.Request().PostForm
		locale := i18n.Locale(f.Get("locale"))
		if !slices.Contains(i18n.Available, locale) {
			return problem.Invalid
		}
		setCookie(c, "__Host-language", string(locale), 365*86400)
		next, err := url.ParseRequestURI(f.Get("next"))
		if err != nil || next.IsAbs() || next.Host != "" || !strings.HasPrefix(next.Path, "/") || strings.HasPrefix(next.Path, "//") {
			return redirect(c, "/")
		}
		return redirect(c, s.Origin+next.RequestURI())
	})
	for path, mediaType := range map[string]string{
		"style.css": "text/css", "pages.css": "text/css",
		"forms.js": "text/javascript", "proof.js": "text/javascript", "theme.js": "text/javascript",
		"icons.svg": "image/svg+xml", "LOGO_FULL.webp": "image/webp", "LOGO_SQUARE.png": "image/png",
	} {
		e.GET("/static/"+path, func(c *echo.Context) error {
			b, err := assets.ReadFile("static/" + path)
			if err != nil {
				return err
			}
			return c.Blob(200, mediaType, b)
		})
	}
	e.GET("/healthz", func(c *echo.Context) error { return c.NoContent(200) })
	e.GET("/challenge", func(c *echo.Context) error {
		p, err := s.Auth.Challenge()
		if err != nil {
			return err
		}
		return c.JSON(200, p)
	})
	e.POST("/code", w.code)
	e.POST("/oauth2/token", w.exchange)
	e.Match([]string{"GET", "POST"}, "/userinfo", w.userInfo)
	for path, h := range map[string]echo.HandlerFunc{
		"/": w.home, "/login": w.login, "/register": w.signup, "/invite": w.signup,
		"/reset": w.reset, "/recover": w.reset, "/terms": w.document, "/privacy": w.document, "/oauth-error": w.oauthError,
		"/account": w.account, "/logout": w.account, "/rebind": w.account, "/update": w.account, "/revoke": w.account,
		"/agreements": w.account, "/consent": w.account,
	} {
		e.Match([]string{"GET", "POST"}, path, h)
	}
	w.adminRoutes(e)
	return e
}

const cookieName = "__Host-bnds"

func cookie(c *echo.Context, name string) string {
	v, err := c.Cookie(name)
	if err != nil {
		return ""
	}
	return v.Value
}

func setCookie(c *echo.Context, name, raw string, maxAge int) {
	c.SetCookie(&http.Cookie{Name: name, Value: raw, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode, MaxAge: maxAge})
}

func sessionKey(c *echo.Context) string { return accounts.Digest(cookie(c, cookieName)) }

func (w *web) protect(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c *echo.Context) (err error) {
		defer func() {
			if recover() != nil {
				err = errors.New("internal error")
			}
		}()
		r := c.Request()
		locale := i18n.Pick(cookie(c, "__Host-language"), r.Header.Get("Accept-Language"))
		ctx := i18n.With(r.Context(), locale)
		r = r.WithContext(ctx)
		c.SetRequest(r)
		c.Response().Header().Set("Content-Language", string(locale))
		c.Response().Header().Set("Vary", "Accept-Language, Cookie")
		h := c.Response().Header()
		h.Set("Cache-Control", "no-store")
		h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		// Native form submissions need Origin. Keep paths and query strings out of Referer.
		h.Set("Referrer-Policy", "strict-origin")
		h.Set("X-Content-Type-Options", "nosniff")
		if strings.HasPrefix(c.Path(), "/static/") || c.Path() == "/healthz" {
			return next(c)
		}
		limit := int64(64 << 10)
		if c.Path() == "/admin/import" {
			limit = 12 << 20
		}
		r.Body = http.MaxBytesReader(c.Response(), r.Body, limit)
		if err = w.Auth.Quota(ctx, "global", 12000, time.Minute); err != nil {
			return err
		}
		if err = w.Auth.Quota(ctx, "ip:"+c.RealIP(), 360, time.Minute); err != nil {
			return err
		}
		if c.Path() == "/oauth2/token" || c.Path() == "/userinfo" {
			return next(c)
		}
		raw := cookie(c, "__Host-csrf")
		if raw == "" {
			raw = accounts.Random()
			setCookie(c, "__Host-csrf", raw, 0)
		}
		csrf := w.Auth.CSRF(raw, sessionKey(c))
		c.Set("csrf", csrf)
		if r.Method == "POST" {
			if r.Header.Get("Origin") != w.Origin {
				slog.Warn("form rejected", "reason", "origin", "route", c.Path())
				return problem.Denied
			}
			if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
				if err = r.ParseMultipartForm(10 << 20); err != nil {
					return problem.Invalid
				}
				defer r.MultipartForm.RemoveAll()
			} else if err = r.ParseForm(); err != nil {
				return problem.Invalid
			}
			if !hmac.Equal([]byte(csrf), []byte(r.PostForm.Get("csrf"))) {
				slog.Warn("form rejected", "reason", "csrf", "route", c.Path())
				return problem.Denied
			}
		}
		if cookie(c, cookieName) != "" {
			a, err := w.Accounts.Session(ctx, sessionKey(c))
			if err != nil && !accounts.IsMissing(err) {
				return err
			}
			c.Set("account", a)
		}
		return next(c)
	}
}

func current(c *echo.Context) accounts.Account { a, _ := c.Get("account").(accounts.Account); return a }

func (w *web) render(c *echo.Context, status int, name string, v page) error {
	if v == nil {
		v = page{}
	}
	v["A"] = current(c)
	v["CSRF"] = c.Get("csrf")
	v["Page"] = name
	locale := i18n.From(c.Request().Context())
	v["Locale"] = string(locale)
	v["URI"] = "/"
	if c.Request().Method == http.MethodGet {
		v["URI"] = c.Request().URL.RequestURI()
	}
	v["Privacy"] = accounts.PrivacyVersion
	v["Terms"] = accounts.TermsVersion
	var b bytes.Buffer
	if err := w.pages[locale].ExecuteTemplate(&b, "layout", v); err != nil {
		slog.Error("Failed to render page", "template", name, "error", err)
		return err
	}
	return c.HTMLBlob(status, b.Bytes())
}

func redirect(c *echo.Context, path string) error { return c.Redirect(http.StatusSeeOther, path) }
