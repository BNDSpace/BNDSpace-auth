package web

import (
	"strings"

	"bndspace-auth/internal/i18n"
	"bndspace-auth/internal/problem"

	"github.com/labstack/echo/v5"
)

func (w *web) oauthError(c *echo.Context) error {
	return w.render(c, 400, "error", page{"Message": i18n.From(c.Request().Context()).Text("errors.oauth")})
}

func (w *web) exchange(c *echo.Context) error {
	req := c.Request()
	if err := req.ParseForm(); err != nil {
		return c.JSON(400, page{"error": "invalid_grant"})
	}
	status, data, err := w.OAuth.Exchange(req.Context(), req.PostForm, req.Header.Get("Authorization"))
	if err != nil {
		return err
	}
	return c.Blob(status, "application/json", data)
}

func (w *web) userInfo(c *echo.Context) error {
	auth := strings.Fields(c.Request().Header.Get("Authorization"))
	if len(auth) == 2 && strings.EqualFold(auth[0], "Bearer") {
		m, err := w.OAuth.UserInfo(c.Request().Context(), auth[1])
		if err == nil {
			return c.JSON(200, m)
		}
		// An application signs people out on 401. Do not answer 401 when the
		// token was never judged.
		if kind := problem.Classify(err); kind == problem.Limited || kind == problem.Unavailable {
			return err
		}
	}
	c.Response().Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
	return c.JSON(401, page{"error": "invalid_token"})
}

func (w *web) consent(c *echo.Context) error {
	code := fields(c)("consent_challenge")
	decision := c.Request().PostForm.Get("decision")
	view, next, err := w.OAuth.Consent(c.Request().Context(), sessionKey(c), code, decision)
	if err != nil {
		return err
	}
	if !view.Ask {
		return redirect(c, next)
	}
	return w.renderForm(c, 200, "consent", page{"Consent": view, "Code": code}, view.ReturnOrigins)
}
