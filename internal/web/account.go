package web

import (
	"net/http"
	"net/url"

	"bndspace-auth/internal/problem"

	"github.com/labstack/echo/v5"
)

func (w *web) account(c *echo.Context) error {
	challenge := c.QueryParam("login_challenge")
	if current(c).Eligible() && challenge != "" {
		return redirect(c, "/login?login_challenge="+url.QueryEscape(challenge))
	}
	origins, err := w.OAuth.LoginReturnOrigins(c.Request().Context(), challenge)
	if err != nil {
		return err
	}
	overview, err := w.Auth.Overview(c.Request().Context(), sessionKey(c))
	if err != nil {
		return err
	}
	return w.renderForm(c, http.StatusOK, "account", page{"Challenge": challenge, "Grants": overview.Grants, "Sessions": overview.Sessions}, origins)
}

func returnToAccount(c *echo.Context) error {
	if challenge := fields(c)("login_challenge"); challenge != "" {
		return redirect(c, "/account?login_challenge="+url.QueryEscape(challenge))
	}
	return redirect(c, "/account")
}

func (w *web) logout(c *echo.Context) error {
	if err := w.Auth.Logout(c.Request().Context(), sessionKey(c), fields(c)("all") == "yes"); err != nil {
		return err
	}
	setCookie(c, cookieName, "", -1)
	return redirect(c, "/login")
}

func (w *web) agreements(c *echo.Context) error {
	if !accepted(fields(c)) {
		return problem.Invalid
	}
	if err := w.Accounts.AcceptAgreements(c.Request().Context(), sessionKey(c)); err != nil {
		return err
	}
	return returnToAccount(c)
}

func (w *web) rebind(c *echo.Context) error {
	f := fields(c)
	if err := w.Roster.Rebind(c.Request().Context(), sessionKey(c), f("student_id"), f("name")); err != nil {
		return err
	}
	return returnToAccount(c)
}

func (w *web) update(c *echo.Context) error {
	f := fields(c)
	if err := w.Auth.Update(c.Request().Context(), sessionKey(c), f("kind"), f("old"), f("value"), f("code")); err != nil {
		return err
	}
	return returnToAccount(c)
}

func (w *web) revoke(c *echo.Context) error {
	if err := w.OAuth.Revoke(c.Request().Context(), sessionKey(c), fields(c)("id")); err != nil {
		return err
	}
	return returnToAccount(c)
}
