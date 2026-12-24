package web

import (
	"io"
	"path/filepath"
	"strconv"
	"strings"

	"bndspace-auth/internal/admin"
	"bndspace-auth/internal/problem"
	"bndspace-auth/internal/roster"

	"github.com/labstack/echo/v5"
)

func (w *web) rosterPage(c *echo.Context) error {
	ctx, f := c.Request().Context(), fields(c)
	if c.Request().Method == "POST" {
		rev, err := strconv.ParseInt(f("revision"), 10, 64)
		if err != nil {
			return problem.Invalid
		}
		e := roster.Entry{StudentID: f("student_id"), RealName: f("name"), Label: f("label"), RosterStatus: f("status")}
		if err = w.Roster.Edit(ctx, sessionKey(c), e, rev); err != nil {
			return err
		}
		return redirect(c, c.Path()+"?q="+e.StudentID)
	}
	filter := roster.Filter{Search: strings.TrimSpace(f("q")), Grade: f("grade"), Division: f("division"), RosterStatus: f("status"), Bound: f("bound"), After: f("after")}
	result, err := w.Roster.List(ctx, current(c), filter)
	if err != nil {
		return err
	}
	v := page{"Path": c.Path(), "Q": filter.Search, "Items": result.Items, "Labels": roster.Grades, "Filter": c.QueryParams(), "Next": nextLink(c, "after", result.Next)}
	return w.render(c, 200, "roster", v)
}

func (w *web) reassign(c *echo.Context) error {
	f := fields(c)
	in := admin.Reassignment{StudentID: f("student_id"), Holder: f("holder"), Email: strings.TrimSpace(f("email"))}
	if err := w.Admin.Reassign(c.Request().Context(), sessionKey(c), in); err != nil {
		return err
	}
	return redirect(c, "/admin/invites")
}

func (w *web) importPage(c *echo.Context) error {
	ctx, key := c.Request().Context(), sessionKey(c)
	form := c.Request().PostForm
	if id := form.Get("preview"); id != "" {
		switch form.Get("action") {
		case "commit":
			choices := make(map[string]string, len(form))
			for field := range form {
				choices[field] = form.Get(field)
			}
			if err := w.Roster.Import(ctx, key, id, choices); err != nil {
				return err
			}
		case "cancel":
			if err := w.Roster.CancelPreview(ctx, key, id); err != nil {
				return err
			}
		default:
			return problem.Invalid
		}
		return redirect(c, "/admin/roster")
	}
	fh, err := c.FormFile("file")
	if err != nil || fh.Size > 10<<20 {
		return problem.BadSheet
	}
	file, err := fh.Open()
	if err != nil {
		return err
	}
	defer file.Close()
	data, err := io.ReadAll(file)
	if err != nil {
		return err
	}
	p, err := w.Roster.Preview(ctx, key, data, strings.ToLower(filepath.Ext(fh.Filename)))
	if err != nil {
		return err
	}
	return w.render(c, 200, "preview", page{"Preview": p, "Path": c.Path()})
}
