package web

import (
	"bytes"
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
	// Caddy resolves the visitor's address and overwrites this header.
	e.IPExtractor = echo.ExtractIPFromRealIPHeader()
	e.HTTPErrorHandler = func(c *echo.Context, err error) {
		if resp, _ := echo.UnwrapResponse(c.Response()); resp != nil && resp.Committed {
			return
		}
		status := echo.StatusCode(err)
		locale := i18n.From(c.Request().Context())
		msg, retry := problem.Message(locale, err), ""
		var unconfirmed oauth.Unconfirmed
		sent := errors.As(err, &unconfirmed)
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
		case errors.Is(err, problem.Restart):
			status = 503
			slog.Warn("Sign-in must restart", "route", c.Path())
		case problem.Classify(err) == problem.Unavailable:
			status = 503
			cause := err
			if sent {
				cause = unconfirmed.Err
			}
			if c.Request().Method == http.MethodGet {
				retry = s.Origin + c.Request().URL.RequestURI()
			} else if challenge := c.Request().PostForm.Get("login_challenge"); challenge != "" {
				retry = s.Origin + "/login?login_challenge=" + url.QueryEscape(challenge)
			}
			slog.Warn("Request failed", "route", c.Path(), "type", fmt.Sprintf("%T", cause), "unconfirmed", sent)
		default:
			status = http.StatusBadRequest
		}
		if protocolRoute(c) {
			body := page{"error": "temporarily_unavailable"}
			if sent {
				// Applications may match this text. See docs/operations.md.
				body["error_description"] = "The code or refresh token may already have been used."
			}
			c.JSON(status, body)
			return
		}
		if c.Path() == "/code" {
			c.JSON(status, page{"message": msg})
			return
		}
		// This page keeps form-action 'self'. Changing the language would reload
		// the challenge from a form, so the browser would block the application.
		f := fields(c)
		signingIn := f("login_challenge") != "" || f("consent_challenge") != ""
		if err = w.render(c, status, "error", page{"Message": msg, "Retry": retry, "HideLanguage": signingIn}); err != nil {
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
	e.GET("/userinfo", w.userInfo)
	e.POST("/userinfo", w.userInfo)
	e.GET("/oauth-error", w.oauthError)
	e.GET("/", w.home)
	e.GET("/terms", w.document)
	e.GET("/privacy", w.document)
	e.GET("/login", w.login)
	e.POST("/login", w.login)
	e.GET("/register", w.signup)
	e.POST("/register", w.signup)
	e.GET("/invite", w.signup)
	e.POST("/invite", w.signup)
	e.GET("/reset", w.reset)
	e.POST("/reset", w.reset)
	e.GET("/recover", w.reset)
	e.POST("/recover", w.reset)

	e.POST("/logout", w.logout, signedIn)
	e.POST("/agreements", w.agreements, signedIn)
	e.GET("/account", w.account, signedIn, w.requireAgreements)
	e.POST("/rebind", w.rebind, signedIn, w.requireAgreements)
	e.POST("/update", w.update, signedIn, w.requireAgreements)
	e.POST("/revoke", w.revoke, signedIn, w.requireAgreements)
	e.GET("/consent", w.consent, signedIn, w.requireAgreements)
	e.POST("/consent", w.consent, signedIn, w.requireAgreements)
	w.adminRoutes(e)
	return e
}

func (w *web) render(c *echo.Context, status int, name string, v page) error {
	return w.renderForm(c, status, name, v, nil)
}

// renderBeforeSSO renders a form shown before SSO has read the challenge.
func (w *web) renderBeforeSSO(c *echo.Context, status int, name string, v page) error {
	challenge := fields(c)("login_challenge")
	origins, err := w.OAuth.LoginReturnOrigins(c.Request().Context(), challenge)
	if err != nil {
		return err
	}
	v["Challenge"] = challenge
	return w.renderForm(c, status, name, v, origins)
}

// renderForm renders a page whose form may lead to the given origins.
func (w *web) renderForm(c *echo.Context, status int, name string, v page, returnOrigins []string) error {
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
	c.Response().Header().Set("Content-Security-Policy", contentPolicy(returnOrigins))
	var b bytes.Buffer
	if err := w.pages[locale].ExecuteTemplate(&b, "layout", v); err != nil {
		slog.Error("Failed to render page", "template", name, "error", err)
		return err
	}
	return c.HTMLBlob(status, b.Bytes())
}

func redirect(c *echo.Context, path string) error { return c.Redirect(http.StatusSeeOther, path) }
