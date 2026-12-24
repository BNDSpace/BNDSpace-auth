package web

import (
	"crypto/hmac"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"bndspace-auth/internal/accounts"
	"bndspace-auth/internal/auth"
	"bndspace-auth/internal/i18n"
	"bndspace-auth/internal/problem"

	"github.com/labstack/echo/v5"
)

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

// Browsers apply form-action to every redirect that follows a form, so a page
// that continues an app's sign-in must also allow that app's origin.
func contentPolicy(origins []string) string {
	return strings.Join(append([]string{"default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"}, origins...), " ")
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
		h.Set("Content-Security-Policy", contentPolicy(nil))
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
		// Check the address first. Requests it refuses must not use up the
		// site-wide limit for everyone else.
		if protocolRoute(c) {
			return w.protectAPI(c, next)
		}
		if w.IPLimit > 0 {
			if err = w.Auth.Quota(ctx, "ip:"+c.RealIP(), w.IPLimit, time.Minute); err != nil {
				return err
			}
		}
		if err = w.Auth.Quota(ctx, "global", auth.GlobalLimit, time.Minute); err != nil {
			return err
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

// Applications call these routes and expect OAuth errors instead of pages.
func protocolRoute(c *echo.Context) bool {
	return c.Path() == "/oauth2/token" || c.Path() == "/userinfo"
}

// An application's server makes every call from one address, so only refused
// calls stay counted against it here. The oauth package limits the others per
// application, once a token proves which one is calling. Count first and
// refund later, so parallel calls cannot all pass before any is counted.
func (w *web) protectAPI(c *echo.Context, next echo.HandlerFunc) error {
	ctx := c.Request().Context()
	refundAddress := func() {}
	var err error
	if w.IPLimit > 0 {
		if refundAddress, err = w.Auth.Charge(ctx, "api:"+c.RealIP(), w.IPLimit, time.Minute); err != nil {
			return err
		}
	}
	refundSite, err := w.Auth.Charge(ctx, "global", auth.GlobalLimit, time.Minute)
	if err != nil {
		refundAddress()
		return err
	}
	err = next(c)
	if errors.Is(err, problem.Limited) {
		// One busy application must not use up the site-wide limit.
		refundSite()
		return err
	}
	resp, _ := echo.UnwrapResponse(c.Response())
	if err != nil || resp == nil || (resp.Status != 400 && resp.Status != 401) {
		refundAddress()
	}
	return err
}

func current(c *echo.Context) accounts.Account { a, _ := c.Get("account").(accounts.Account); return a }

func signedIn(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c *echo.Context) error {
		if current(c).Sub == "" {
			return redirect(c, "/login")
		}
		return next(c)
	}
}

func (w *web) requireAgreements(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c *echo.Context) error {
		if !current(c).Agreed {
			return w.renderBeforeSSO(c, http.StatusOK, "agreements", page{})
		}
		return next(c)
	}
}

func managerOnly(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c *echo.Context) error {
		if !current(c).Manager() {
			return problem.Denied
		}
		if c.Request().Method == http.MethodPost && fields(c)("confirm") != "yes" {
			return problem.Key("errors.confirm")
		}
		return next(c)
	}
}

func developerOnly(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c *echo.Context) error {
		if !current(c).Developer() {
			return problem.Denied
		}
		return next(c)
	}
}
