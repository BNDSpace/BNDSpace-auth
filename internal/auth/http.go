package auth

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
	"sync"
	"time"

	"bndspace-auth/internal/i18n"
	"bndspace-auth/internal/store"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/labstack/echo/v4"
)

//go:embed templates/* static/*
var assets embed.FS

type web struct {
	*Service
	pages    map[i18n.Locale]*template.Template
	previews sync.Map
}
type page map[string]any

func SafeMessage(locale i18n.Locale, err error) string {
	var row invalidRow
	if errors.As(err, &row) {
		return locale.Text(row.Error(), int(row))
	}
	return locale.Text(errorKey(err))
}

func errorKey(err error) string {
	var p problem
	var pg *pgconn.PgError
	var row invalidRow
	switch {
	case errors.As(err, &p):
		return p.Error()
	case errors.As(err, &row):
		return row.Error()
	case errors.Is(err, pgx.ErrNoRows):
		return expired.Error()
	case errors.As(err, &pg) && pg.Code == "23505":
		return "errors.duplicate"
	default:
		return "errors.service"
	}
}

func templates() map[i18n.Locale]*template.Template {
	pages := make(map[i18n.Locale]*template.Template)
	for _, locale := range i18n.Available {
		funcs := template.FuncMap{
			"tr": locale.Text, "enum": locale.Enum, "scope": func(k string) string { return locale.Text(scopeNames[k]) },
			"contains": slices.Contains[[]string, string], "join": strings.Join,
			"date": func(v time.Time) string { return v.UTC().Format("2006-01-02 15:04 UTC") },
		}
		pages[locale] = template.Must(template.New("pages").Funcs(funcs).ParseFS(assets, "templates/*.html"))
	}
	return pages
}

func (s *Service) Handler() http.Handler {
	w := &web{Service: s, pages: templates()}
	e := echo.New()
	e.IPExtractor = echo.ExtractIPFromXFFHeader()
	e.HTTPErrorHandler = func(err error, c echo.Context) {
		if c.Response().Committed {
			return
		}
		status := 400
		var he *echo.HTTPError
		locale := i18n.From(c.Request().Context())
		msg := SafeMessage(locale, err)
		switch {
		case errors.As(err, &he):
			status = he.Code
			msg = locale.Text("errors.request")
			if status == 404 {
				msg = locale.Text("errors.notFound")
			}
		case errors.Is(err, denied):
			status = 403
		case errors.Is(err, limited):
			status = 429
		case errorKey(err) == "errors.service":
			status = 503
			slog.Warn("请求未完成", "route", c.Path(), "type", fmt.Sprintf("%T", err))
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
	e.POST("/language", func(c echo.Context) error {
		f := c.Request().PostForm
		locale := i18n.Locale(f.Get("locale"))
		if !slices.Contains(i18n.Available, locale) {
			return invalid
		}
		setCookie(c, "__Host-language", string(locale), 365*86400)
		next, err := url.ParseRequestURI(f.Get("next"))
		if err != nil || next.IsAbs() || next.Host != "" || !strings.HasPrefix(next.Path, "/") || strings.HasPrefix(next.Path, "//") {
			return redirect(c, "/")
		}
		return redirect(c, s.Origin+next.RequestURI())
	})
	for _, path := range []string{"style.css", "forms.js", "proof.js"} {
		e.GET("/static/"+path, func(c echo.Context) error {
			b, err := assets.ReadFile("static/" + path)
			if err != nil {
				return err
			}
			t := "text/javascript"
			if path == "style.css" {
				t = "text/css"
			}
			return c.Blob(200, t, b)
		})
	}
	e.GET("/healthz", func(c echo.Context) error { return c.NoContent(200) })
	e.GET("/challenge", func(c echo.Context) error {
		p, err := s.challenge()
		if err != nil {
			return err
		}
		return c.JSON(200, p)
	})
	e.POST("/code", w.code)
	e.POST("/oauth2/token", s.exchange)
	e.Match([]string{"GET", "POST"}, "/userinfo", w.userInfo)
	for _, path := range []string{"/", "/login", "/register", "/invite", "/reset", "/recover", "/consent", "/agreements", "/privacy", "/terms", "/oauth-error", "/account", "/logout", "/rebind", "/update", "/revoke"} {
		e.Match([]string{"GET", "POST"}, path, w.public)
	}
	for _, path := range []string{"/admin", "/admin/accounts", "/admin/roster", "/admin/import", "/admin/invites", "/admin/audit", "/admin/clients", "/admin/settings"} {
		e.Match([]string{"GET", "POST"}, path, w.admin)
	}
	return e
}

const cookieName = "__Host-bnds"

func cookie(c echo.Context, name string) string {
	v, err := c.Cookie(name)
	if err != nil {
		return ""
	}
	return v.Value
}

func setCookie(c echo.Context, name, raw string, maxAge int) {
	c.SetCookie(&http.Cookie{Name: name, Value: raw, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode, MaxAge: maxAge})
}

func sessionKey(c echo.Context) string { return digest(cookie(c, cookieName)) }

func (w *web) protect(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) (err error) {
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
		if err = w.quota(ctx, "global", 12000, time.Minute); err != nil {
			return err
		}
		if err = w.quota(ctx, "ip:"+c.RealIP(), 360, time.Minute); err != nil {
			return err
		}
		if c.Path() == "/oauth2/token" || c.Path() == "/userinfo" {
			return next(c)
		}
		raw := cookie(c, "__Host-csrf")
		if raw == "" {
			raw = random()
			setCookie(c, "__Host-csrf", raw, 0)
		}
		csrf := w.mac("csrf:" + raw + ":" + sessionKey(c))
		c.Set("csrf", csrf)
		if r.Method == "POST" {
			if r.Header.Get("Origin") != w.Origin {
				slog.Warn("form rejected", "reason", "origin", "route", c.Path())
				return denied
			}
			if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
				if err = r.ParseMultipartForm(10 << 20); err != nil {
					return invalid
				}
				defer r.MultipartForm.RemoveAll()
			} else if err = r.ParseForm(); err != nil {
				return invalid
			}
			if !hmac.Equal([]byte(csrf), []byte(r.PostForm.Get("csrf"))) {
				slog.Warn("form rejected", "reason", "csrf", "route", c.Path())
				return denied
			}
		}
		if cookie(c, cookieName) != "" {
			a, err := session(ctx, w.DB, sessionKey(c))
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
			c.Set("account", a)
		}
		return next(c)
	}
}

func current(c echo.Context) Account { a, _ := c.Get("account").(Account); return a }

func (w *web) render(c echo.Context, status int, name string, v page) error {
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
	v["Privacy"] = privacyVersion
	v["Terms"] = termsVersion
	var b bytes.Buffer
	if err := w.pages[locale].ExecuteTemplate(&b, "layout", v); err != nil {
		slog.Error("页面渲染失败", "template", name, "error", err)
		return err
	}
	return c.HTMLBlob(status, b.Bytes())
}

func redirect(c echo.Context, path string) error { return c.Redirect(http.StatusSeeOther, path) }

func (w *web) code(c echo.Context) error {
	ctx := c.Request().Context()
	if err := w.proof(ctx, c.Request().PostForm.Get("proof")); err != nil {
		return err
	}
	purpose := c.Request().PostForm.Get("purpose")
	if purpose == "email" {
		a := current(c)
		if a.Sub == "" || !a.Agreed {
			return denied
		}
		purpose += ":" + a.Sub
	} else if purpose == "register" {
		f := c.Request().PostForm.Get
		if !accepted(f) {
			return problem("errors.agreements")
		}
		err := w.write(ctx, "", func(t *change) error {
			if err := t.registrationOpen(); err != nil {
				return err
			}
			_, err := t.bound(f("student_id"), f("name"))
			return err
		})
		if err != nil {
			return err
		}
	} else if purpose != "recover" {
		return invalid
	}
	if err := w.SendCode(ctx, purpose, c.Request().PostForm.Get("email")); err != nil {
		return err
	}
	return c.JSON(200, page{"message": i18n.From(ctx).Text("result.code")})
}

func (w *web) userInfo(c echo.Context) error {
	auth := strings.Fields(c.Request().Header.Get("Authorization"))
	if len(auth) == 2 && strings.EqualFold(auth[0], "Bearer") {
		if m, err := w.UserInfo(c.Request().Context(), auth[1]); err == nil {
			return c.JSON(200, m)
		}
	}
	c.Response().Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
	return c.JSON(401, page{"error": "invalid_token"})
}

func accepted(f func(string) string) bool {
	return f("age") == "yes" && f("privacy") == privacyVersion && f("terms") == termsVersion
}

func (w *web) public(c echo.Context) error {
	ctx := c.Request().Context()
	path := c.Path()
	key := sessionKey(c)
	a := current(c)
	post := c.Request().Method == "POST"
	f := c.QueryParam
	if post {
		f = c.Request().PostForm.Get
	}
	accept := accepted(f)
	challenge := f("login_challenge")
	v := page{"Challenge": challenge, "Token": f("token")}
	switch path {
	case "/":
		if a.Sub == "" {
			return redirect(c, "/login")
		}
		return redirect(c, "/account")
	case "/terms", "/privacy":
		return w.render(c, 200, path[1:], v)
	case "/oauth-error":
		return w.render(c, 400, "error", page{"Message": i18n.From(ctx).Text("errors.oauth")})
	case "/login":
		if post {
			if err := w.proof(ctx, f("proof")); err != nil {
				return err
			}
			raw, err := w.Login(ctx, strings.TrimSpace(f("login")), f("password"))
			if err != nil {
				return err
			}
			setCookie(c, cookieName, raw, int(w.TTL.Seconds()))
			if challenge == "" {
				return redirect(c, "/account")
			}
			key = digest(raw)
			if a, err = session(ctx, w.DB, key); err != nil {
				return err
			}
		}
		if a.Sub != "" && challenge != "" {
			if !a.eligible() {
				return redirect(c, "/account?login_challenge="+url.QueryEscape(challenge))
			}
			next, err := w.SSO(ctx, key, challenge, post)
			if err == nil {
				return redirect(c, next)
			}
			if err != reauth {
				return err
			}
		}
		return w.render(c, 200, "login", v)
	case "/register", "/invite":
		if path == "/invite" {
			var identity, role string
			err := w.DB.QueryRow(ctx, `SELECT identity,privilege FROM invitations WHERE digest=$1 AND used_at IS NULL AND cancelled_at IS NULL AND expires_at>now()`, digest(f("token"))).Scan(&identity, &role)
			if err != nil {
				return expired
			}
			v["Identity"] = identity
			v["Role"] = role
		} else {
			v["Identity"] = "student"
			v["Token"] = ""
		}
		if post {
			if err := w.proof(ctx, f("proof")); err != nil {
				return err
			}
			_, err := w.Register(ctx, Registration{Nick: f("nickname"), Name: f("name"), StudentID: f("student_id"), Email: f("email"), Code: f("code"), Password: f("password"), Accepted: accept, Invitation: v["Token"].(string)})
			if err != nil {
				return err
			}
			return redirect(c, "/login")
		}
		return w.render(c, 200, "register", v)
	case "/recover", "/reset":
		if path == "/recover" {
			v["Token"] = ""
		} else if f("token") == "" {
			return expired
		}
		if post {
			if err := w.proof(ctx, f("proof")); err != nil {
				return err
			}
			if err := w.Reset(ctx, v["Token"].(string), f("email"), f("code"), f("password")); err != nil {
				return err
			}
			return redirect(c, "/login")
		}
		return w.render(c, 200, "reset", v)
	}
	if a.Sub == "" {
		return redirect(c, "/login")
	}
	if post && path == "/logout" {
		if err := w.Logout(ctx, key, f("all") == "yes"); err != nil {
			return err
		}
		setCookie(c, cookieName, "", -1)
		return redirect(c, "/login")
	}
	if path == "/agreements" && post {
		if !accept {
			return invalid
		}
		if err := w.write(ctx, key, func(t *change) error { return t.agreements(t.actor) }); err != nil {
			return err
		}
		return redirect(c, "/account?login_challenge="+url.QueryEscape(challenge))
	}
	if !a.Agreed {
		return w.render(c, 200, "agreements", v)
	}
	if path == "/account" {
		if a.eligible() && challenge != "" {
			return redirect(c, "/login?login_challenge="+url.QueryEscape(challenge))
		}
		return w.accountPage(c, v)
	}
	if path == "/consent" {
		code := f("consent_challenge")
		decision := ""
		if post {
			decision = c.Request().PostForm.Get("decision")
		}
		view, next, err := w.Consent(ctx, key, code, decision)
		if err != nil {
			return err
		}
		if !view.Ask {
			return redirect(c, next)
		}
		v["Consent"] = view
		v["Code"] = code
		return w.render(c, 200, "consent", v)
	}
	if !post {
		return denied
	}
	var err error
	switch path {
	case "/rebind":
		err = w.Rebind(ctx, key, f("student_id"), f("name"))
	case "/update":
		err = w.Update(ctx, key, f("kind"), f("old"), f("value"), f("code"))
	case "/revoke":
		err = w.Revoke(ctx, key, f("id"))
	default:
		return denied
	}
	if err != nil {
		return err
	}
	return redirect(c, "/account?login_challenge="+url.QueryEscape(challenge))
}

func list[T any](c echo.Context, db store.DBTX, sql string, args ...any) ([]T, error) {
	rows, err := db.Query(c.Request().Context(), sql, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[T])
}

func (w *web) accountPage(c echo.Context, v page) error {
	id := current(c).Sub
	grants, err := list[struct {
		ID, Name string
		Scopes   []string
	}](c, w.DB, `SELECT c.id,c.name,g.scopes FROM app_grants g JOIN clients c ON c.id=g.client_id WHERE account_id=$1 ORDER BY c.name`, id)
	if err != nil {
		return err
	}
	sessions, err := list[struct {
		Current    bool
		Start, End time.Time
	}](c, w.DB, "SELECT digest=$2,created_at,expires_at FROM sessions WHERE account_id=$1 AND expires_at>now() ORDER BY created_at DESC", id, sessionKey(c))
	if err != nil {
		return err
	}
	v["Grants"] = grants
	v["Sessions"] = sessions
	return w.render(c, 200, "account", v)
}
