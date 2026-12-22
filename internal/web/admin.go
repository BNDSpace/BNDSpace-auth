package web

import (
	"math"
	"regexp"
	"strconv"
	"strings"

	"bndspace-auth/internal/accounts"
	"bndspace-auth/internal/admin"
	"bndspace-auth/internal/oauth"
	"bndspace-auth/internal/problem"

	"github.com/labstack/echo/v4"
)

var uuidPattern = regexp.MustCompile(`(?i)^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

// Keep repeated audit participants recognizable without displaying their UUID.
func auditRef(value string) string {
	if uuidPattern.MatchString(value) {
		return "#" + accounts.Digest(value)[:12]
	}
	return value
}

func (w *web) adminRoutes(e *echo.Echo) {
	for path, h := range map[string]echo.HandlerFunc{
		"/admin":          func(c echo.Context) error { return redirect(c, "/admin/accounts") },
		"/admin/accounts": w.accountsPage, "/admin/invites": w.invitesPage, "/admin/roster": w.rosterPage,
		"/admin/import": w.importPage, "/admin/audit": w.auditPage, "/admin/settings": w.settingsPage, "/admin/clients": w.clientsPage,
	} {
		e.Match([]string{"GET", "POST"}, path, h, managerOnly)
	}
}

func managerOnly(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		a := current(c)
		if !a.Manager() || ((c.Path() == "/admin/clients" || c.Path() == "/admin/settings") && !a.Developer()) {
			return problem.Denied
		}
		if c.Request().Method == "POST" && fields(c)("confirm") != "yes" {
			return problem.Key("errors.confirm")
		}
		return next(c)
	}
}

func (w *web) accountsPage(c echo.Context) error {
	ctx, f := c.Request().Context(), fields(c)
	if c.Request().Method == "POST" {
		link, err := w.Admin.Apply(ctx, sessionKey(c), admin.Action{Target: f("id"), Action: f("action"), Role: f("role"), Reason: f("reason")})
		if err != nil {
			return err
		}
		if link != "" {
			return w.render(c, 200, "result", page{"Value": w.Origin + "/reset?token=" + link, "Title": "result.reset"})
		}
		return redirect(c, c.Path())
	}
	filter := strings.TrimSpace(f("q"))
	items, err := w.Accounts.List(ctx, current(c), filter, f("after"))
	if err != nil {
		return err
	}
	v := page{"Q": filter, "Path": c.Path(), "Items": items}
	if len(items) == 100 {
		v["After"] = items[99].Sub
	}
	return w.render(c, 200, "accounts", v)
}

func (w *web) invitesPage(c echo.Context) error {
	ctx, key, f := c.Request().Context(), sessionKey(c), fields(c)
	if c.Request().Method == "POST" {
		var err error
		if f("id") != "" {
			err = w.Admin.CancelInvite(ctx, key, f("id"))
		} else {
			err = w.Admin.Invite(ctx, key, admin.Invite{Email: f("email"), Name: f("name"), Identity: "staff", Role: f("role"), Reason: f("reason")})
		}
		if err != nil {
			return err
		}
		return redirect(c, c.Path())
	}
	items, err := w.Admin.Pending(ctx, current(c))
	if err != nil {
		return err
	}
	return w.render(c, 200, "invites", page{"Path": c.Path(), "Items": items})
}

func (w *web) auditPage(c echo.Context) error {
	f := fields(c)
	filter := strings.TrimSpace(f("q"))
	before, err := strconv.ParseInt(f("before"), 10, 64)
	if err != nil {
		before = math.MaxInt64
	}
	items, err := w.Admin.Audit(c.Request().Context(), current(c), filter, before)
	if err != nil {
		return err
	}
	v := page{"Path": c.Path(), "Items": items, "Q": filter}
	if len(items) == 100 {
		v["Before"] = items[99].ID
	}
	return w.render(c, 200, "audit", v)
}

func (w *web) settingsPage(c echo.Context) error {
	ctx, f := c.Request().Context(), fields(c)
	if c.Request().Method == "POST" {
		if err := w.Admin.SetRegistration(ctx, sessionKey(c), f("registration"), f("reason")); err != nil {
			return err
		}
		return redirect(c, c.Path())
	}
	mode, err := w.Admin.Registration(ctx, current(c))
	if err != nil {
		return err
	}
	return w.render(c, 200, "settings", page{"Path": c.Path(), "Mode": mode})
}

func (w *web) clientsPage(c echo.Context) error {
	ctx, f := c.Request().Context(), fields(c)
	if c.Request().Method == "POST" {
		client := oauth.Client{ID: f("id"), Name: f("name"), Public: f("public") == "yes", Trusted: f("trusted") == "yes",
			Enabled: f("enabled") == "yes", Scopes: c.Request().PostForm["scope"], Redirects: strings.Fields(f("redirects"))}
		secret, err := w.OAuth.SaveClient(ctx, sessionKey(c), client, f("rotate") == "yes")
		if err != nil {
			return err
		}
		if secret != "" {
			return w.render(c, 200, "result", page{"Value": secret, "Title": "result.secret"})
		}
		return redirect(c, c.Path())
	}
	items, client, err := w.OAuth.Clients(ctx, current(c), f("id"))
	if err != nil {
		return err
	}
	return w.render(c, 200, "clients", page{"Path": c.Path(), "Items": items, "Client": client, "Scopes": oauth.ScopeNames})
}
