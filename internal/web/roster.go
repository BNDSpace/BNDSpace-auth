package web

import (
	"io"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"bndspace-auth/internal/accounts"
	"bndspace-auth/internal/problem"
	"bndspace-auth/internal/roster"

	"github.com/labstack/echo/v4"
)

func (w *web) rosterPage(c echo.Context) error {
	ctx, f := c.Request().Context(), fields(c)
	if c.Request().Method == "POST" {
		rev, err := strconv.ParseInt(f("revision"), 10, 64)
		if err != nil {
			return problem.Invalid
		}
		e := roster.Entry{StudentID: f("student_id"), Name: f("name"), Label: f("label"), Status: f("status")}
		if err = w.Roster.Edit(ctx, sessionKey(c), e, rev, f("reason")); err != nil {
			return err
		}
		return redirect(c, c.Path()+"?q="+e.StudentID)
	}
	filter := roster.Filter{Search: strings.TrimSpace(f("q")), Grade: f("grade"), Division: f("division"), Status: f("status"), Bound: f("bound"), After: f("after")}
	items, err := w.Roster.List(ctx, current(c), filter)
	if err != nil {
		return err
	}
	values := c.QueryParams()
	v := page{"Path": c.Path(), "Q": filter.Search, "Items": items, "Labels": roster.Grades, "Filter": values}
	if len(items) == 100 {
		values.Set("after", items[99].StudentID)
		v["Next"] = "?" + values.Encode()
	}
	return w.render(c, 200, "roster", v)
}

func (w *web) importPage(c echo.Context) error {
	if c.Request().Method != "POST" {
		return redirect(c, "/admin/roster")
	}
	ctx, key := c.Request().Context(), sessionKey(c)
	if id := c.Request().PostForm.Get("preview"); id != "" {
		val, ok := w.previews.Load(id)
		if !ok {
			return problem.Expired
		}
		p := val.(roster.Preview)
		if p.Owner != current(c).Sub {
			return problem.Denied
		}
		if action := c.Request().PostForm.Get("action"); action == "commit" {
			choices := map[string]string{}
			for _, d := range p.Changes {
				if d.Conflict {
					choices[d.Old.ID] = c.Request().PostForm.Get(d.Old.ID)
				}
			}
			if err := w.Roster.Import(ctx, key, p, choices); err != nil {
				return err
			}
		} else if action != "cancel" {
			return problem.Invalid
		}
		w.previews.Delete(id)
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
	id := accounts.Random()
	w.previews.Store(id, p)
	time.AfterFunc(15*time.Minute, func() { w.previews.Delete(id) })
	return w.render(c, 200, "preview", page{"ID": id, "Preview": p, "Path": c.Path()})
}
