package web

import (
	"net/url"
	"strings"

	"bndspace-auth/internal/accounts"
	"bndspace-auth/internal/auth"
	"bndspace-auth/internal/i18n"
	"bndspace-auth/internal/problem"

	"github.com/labstack/echo/v5"
)

func fields(c *echo.Context) func(string) string {
	if c.Request().Method == "POST" {
		return c.Request().PostForm.Get
	}
	return c.QueryParam
}

func accepted(f func(string) string) bool {
	return accounts.Accepted(f("age"), f("privacy"), f("terms"))
}

func (w *web) home(c *echo.Context) error {
	if current(c).Sub == "" {
		return redirect(c, "/login")
	}
	return redirect(c, "/account")
}

func (w *web) document(c *echo.Context) error {
	return w.render(c, 200, c.Path()[1:], nil)
}

func (w *web) code(c *echo.Context) error {
	ctx := c.Request().Context()
	if err := w.Auth.Proof(ctx, c.Request().PostForm.Get("proof")); err != nil {
		return err
	}
	f := fields(c)
	err := w.Auth.SendCode(ctx, sessionKey(c), auth.CodeRequest{
		Purpose: f("purpose"), Email: f("email"), Accepted: accepted(f),
		StudentID: f("student_id"), RealName: f("name"),
	})
	if err != nil {
		return err
	}
	return c.JSON(200, page{"message": i18n.From(ctx).Text("result.code")})
}

func (w *web) login(c *echo.Context) error {
	ctx, key, a := c.Request().Context(), sessionKey(c), current(c)
	post, f := c.Request().Method == "POST", fields(c)
	challenge := f("login_challenge")
	v := page{"Challenge": challenge}

	if post {
		if err := w.Auth.Proof(ctx, f("proof")); err != nil {
			return err
		}
		raw, err := w.Auth.Login(ctx, strings.TrimSpace(f("login")), f("password"))
		if err == problem.BadLogin {
			v["Message"] = problem.Message(i18n.From(ctx), err)
			v["Login"] = f("login")
			return w.render(c, 400, "login", v)
		}
		if err != nil {
			return err
		}
		setCookie(c, cookieName, raw, int(w.TTL.Seconds()))
		if challenge == "" {
			return redirect(c, "/account")
		}
		key = accounts.Digest(raw)
		if a, err = w.Accounts.Session(ctx, key); err != nil {
			return err
		}
	}
	if a.Sub != "" && challenge != "" {
		if !a.Eligible() {
			return redirect(c, "/account?login_challenge="+url.QueryEscape(challenge))
		}
		next, err := w.OAuth.SSO(ctx, key, challenge, post)
		if err == nil {
			return redirect(c, next)
		}
		if err != problem.Reauth {
			return err
		}
	}
	return w.render(c, 200, "login", v)

}

func (w *web) signup(c *echo.Context) error {
	ctx, f := c.Request().Context(), fields(c)
	token := ""
	v := page{"Identity": "student"}
	if c.Path() == "/invite" {
		token = f("token")
		info, err := w.Auth.Invitation(ctx, token)
		if err != nil {
			return problem.Expired
		}
		v["Identity"], v["Privilege"] = info.Identity, info.Privilege
	}
	v["Token"] = token
	if c.Request().Method == "POST" {
		if err := w.Auth.Proof(ctx, f("proof")); err != nil {
			return err
		}
		_, err := w.Auth.Register(ctx, auth.Registration{Nickname: f("nickname"), RealName: f("name"), StudentID: f("student_id"),
			Email: f("email"), Code: f("code"), Password: f("password"), Accepted: accepted(f), Invitation: token})
		if err != nil {
			return err
		}
		return redirect(c, "/login")
	}
	return w.render(c, 200, "register", v)
}

func (w *web) reset(c *echo.Context) error {
	ctx, f := c.Request().Context(), fields(c)
	token := ""
	if c.Path() == "/reset" {
		token = f("token")
		if token == "" {
			return problem.Expired
		}
	}
	if c.Request().Method == "POST" {
		if err := w.Auth.Proof(ctx, f("proof")); err != nil {
			return err
		}
		if err := w.Auth.Reset(ctx, token, f("email"), f("code"), f("password")); err != nil {
			return err
		}
		return redirect(c, "/login")
	}
	return w.render(c, 200, "reset", page{"Token": token})
}

func (w *web) account(c *echo.Context) error {
	ctx, path, key, a := c.Request().Context(), c.Path(), sessionKey(c), current(c)
	post, f := c.Request().Method == "POST", fields(c)
	challenge := f("login_challenge")
	accept := accepted(f)
	v := page{"Challenge": challenge}
	if a.Sub == "" {
		return redirect(c, "/login")
	}
	if post && path == "/logout" {
		if err := w.Auth.Logout(ctx, key, f("all") == "yes"); err != nil {
			return err
		}
		setCookie(c, cookieName, "", -1)
		return redirect(c, "/login")
	}
	if path == "/agreements" && post {
		if !accept {
			return problem.Invalid
		}
		if err := w.Accounts.AcceptAgreements(ctx, key); err != nil {
			return err
		}
		return redirect(c, "/account?login_challenge="+url.QueryEscape(challenge))
	}
	if !a.Agreed {
		return w.render(c, 200, "agreements", v)
	}
	if path == "/account" {
		if a.Eligible() && challenge != "" {
			return redirect(c, "/login?login_challenge="+url.QueryEscape(challenge))
		}
		overview, err := w.Auth.Overview(ctx, key)
		if err != nil {
			return err
		}
		v["Grants"] = overview.Grants
		v["Sessions"] = overview.Sessions
		return w.render(c, 200, "account", v)
	}
	if path == "/consent" {
		code := f("consent_challenge")
		decision := ""
		if post {
			decision = c.Request().PostForm.Get("decision")
		}
		view, next, err := w.OAuth.Consent(ctx, key, code, decision)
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
		return problem.Denied
	}
	var err error
	switch path {
	case "/rebind":
		err = w.Roster.Rebind(ctx, key, f("student_id"), f("name"))
	case "/update":
		err = w.Auth.Update(ctx, key, f("kind"), f("old"), f("value"), f("code"))
	case "/revoke":
		err = w.OAuth.Revoke(ctx, key, f("id"))
	default:
		return problem.Denied
	}
	if err != nil {
		return err
	}
	return redirect(c, "/account?login_challenge="+url.QueryEscape(challenge))
}
