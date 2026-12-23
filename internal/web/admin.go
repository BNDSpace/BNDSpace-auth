package web

import (
	"math"
	"strconv"
	"strings"

	"bndspace-auth/internal/admin"
	"bndspace-auth/internal/oauth"

	"github.com/labstack/echo/v5"
)

func (w *web) adminRoutes(e *echo.Echo) {
	e.GET("/admin", func(c *echo.Context) error { return redirect(c, "/admin/accounts") }, managerOnly)
	e.GET("/admin/accounts", w.accountsPage, managerOnly)
	e.POST("/admin/accounts", w.accountsPage, managerOnly)
	e.GET("/admin/invites", w.invitesPage, managerOnly)
	e.POST("/admin/invites", w.invitesPage, managerOnly)
	e.GET("/admin/roster", w.rosterPage, managerOnly)
	e.POST("/admin/roster", w.rosterPage, managerOnly)
	e.POST("/admin/reassign", w.reassign, managerOnly)
	e.POST("/admin/import", w.importPage, managerOnly)
	e.GET("/admin/audit", w.auditPage, managerOnly)
	e.GET("/admin/settings", w.settingsPage, developerOnly, managerOnly)
	e.POST("/admin/settings", w.settingsPage, developerOnly, managerOnly)
	e.GET("/admin/clients", w.clientsPage, developerOnly, managerOnly)
	e.POST("/admin/clients", w.clientsPage, developerOnly, managerOnly)
}

func nextLink(c *echo.Context, key, cursor string) string {
	if cursor == "" {
		return ""
	}
	params := c.Request().URL.Query()
	params.Set(key, cursor)
	return "?" + params.Encode()
}

func (w *web) accountsPage(c *echo.Context) error {
	ctx, f := c.Request().Context(), fields(c)
	if c.Request().Method == "POST" {
		link, err := w.Admin.Apply(ctx, sessionKey(c), admin.Action{Target: f("id"), Action: f("action"), Privilege: f("role")})
		if err != nil {
			return err
		}
		if link != "" {
			return w.render(c, 200, "result", page{"Value": w.Origin + "/reset?token=" + link, "Title": "result.reset"})
		}
		return redirect(c, c.Path())
	}
	filter := strings.TrimSpace(f("q"))
	result, err := w.Accounts.List(ctx, current(c), filter, f("after"))
	if err != nil {
		return err
	}
	v := page{"Path": c.Path(), "Q": filter, "Items": result.Items, "Next": nextLink(c, "after", result.Next)}
	return w.render(c, 200, "accounts", v)
}

func (w *web) invitesPage(c *echo.Context) error {
	ctx, key, f := c.Request().Context(), sessionKey(c), fields(c)
	if c.Request().Method == "POST" {
		var err error
		if f("id") != "" {
			err = w.Admin.CancelInvite(ctx, key, f("id"))
		} else {
			err = w.Admin.Invite(ctx, key, admin.Invite{Email: f("email"), RealName: f("name"), Identity: "staff", Privilege: f("role")})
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

func (w *web) auditPage(c *echo.Context) error {
	f := fields(c)
	filter := strings.TrimSpace(f("q"))
	before, err := strconv.ParseInt(f("before"), 10, 64)
	if err != nil {
		before = math.MaxInt64
	}
	result, err := w.Admin.Audit(c.Request().Context(), current(c), filter, before)
	if err != nil {
		return err
	}
	v := page{"Path": c.Path(), "Q": filter, "Items": result.Items, "Next": nextLink(c, "before", result.Next)}
	return w.render(c, 200, "audit", v)
}

func (w *web) settingsPage(c *echo.Context) error {
	ctx, f := c.Request().Context(), fields(c)
	if c.Request().Method == "POST" {
		if err := w.Admin.SetRegistration(ctx, sessionKey(c), f("registration")); err != nil {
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

func (w *web) clientsPage(c *echo.Context) error {
	ctx, f := c.Request().Context(), fields(c)
	if c.Request().Method == "POST" {
		client := oauth.ClientConfig{ID: f("id"), Name: f("name"), Public: f("public") == "yes", Trusted: f("trusted") == "yes",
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
