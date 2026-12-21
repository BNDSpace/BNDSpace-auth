package auth

import (
	"io"
	"math"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"bndspace-auth/internal/store"
	"github.com/jackc/pgx/v5"
	"github.com/labstack/echo/v4"
)

func (w *web) admin(c echo.Context) error {
	a := current(c)
	if !a.manager() {
		return denied
	}
	key, ctx, path := sessionKey(c), c.Request().Context(), c.Path()
	q := store.New(w.DB)
	post := c.Request().Method == "POST"
	f := c.QueryParam
	if post {
		f = c.Request().PostForm.Get
	}
	if (path == "/admin/clients" || path == "/admin/settings") && a.Role != "dev" {
		return denied
	}
	filter := strings.TrimSpace(f("q"))
	v := page{"Q": filter, "Path": path}
	if post && f("confirm") != "yes" {
		return problem("errors.confirm")
	}
	switch path {
	case "/admin":
		return redirect(c, "/admin/accounts")
	case "/admin/accounts":
		if post {
			link, err := w.Admin(ctx, key, AdminAction{f("id"), f("action"), f("role"), f("reason")})
			if err != nil {
				return err
			}
			if link != "" {
				return w.render(c, 200, "result", page{"Value": w.Origin + "/reset?token=" + link, "Title": "result.reset"})
			}
			return redirect(c, path)
		}
		rows, err := w.DB.Query(ctx, accountQuery+`WHERE ($1='dev' OR a.privilege='user') AND a.status<>'deleted'
    AND ($2='' OR a.sub::text=$2 OR a.nickname ILIKE '%'||$2||'%' OR a.username=$2 OR lower(a.email)=lower($2) OR s.student_id=$2)
    AND a.sub::text>$3 ORDER BY a.sub LIMIT 100`, a.Role, filter, f("after"))
		if err != nil {
			return err
		}
		items, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Account])
		if err != nil {
			return err
		}
		v["Items"] = items
		if len(items) == 100 {
			v["After"] = items[99].Sub
		}
	case "/admin/invites":
		if post {
			var err error
			if f("id") != "" {
				err = w.CancelInvite(ctx, key, f("id"))
			} else {
				err = w.Invite(ctx, key, "", Invite{f("email"), f("name"), "staff", f("role"), f("reason")})
			}
			if err != nil {
				return err
			}
			return redirect(c, path)
		}
		items, err := list[struct {
			ID, Email, Identity, Role string
			End                       time.Time
		}](c, w.DB, `SELECT id::text,email,identity,privilege,expires_at FROM invitations
    WHERE cancelled_at IS NULL AND used_at IS NULL AND expires_at>now() AND ($1='dev' OR privilege='user') ORDER BY expires_at`, a.Role)
		if err != nil {
			return err
		}
		v["Items"] = items
	case "/admin/roster":
		if post {
			rev, err := strconv.ParseInt(f("revision"), 10, 64)
			if err != nil {
				return invalid
			}
			e := Entry{StudentID: f("student_id"), Name: f("name"), Label: f("label"), Status: f("status")}
			if err = w.Edit(ctx, key, e, rev, f("reason")); err != nil {
				return err
			}
			return redirect(c, path+"?q="+e.StudentID)
		}
		items, err := roster(ctx, w.DB, `WHERE ($1='' OR r.student_id=$1 OR r.name ILIKE '%'||$1||'%')
   AND ($2='' OR r.grade::text=$2) AND ($3='' OR r.division=$3)
   AND ($4='' OR r.roster_status=$4) AND ($5='' OR (s.account_id IS NOT NULL)=($5='yes'))
   AND r.student_id>$6 ORDER BY r.student_id LIMIT 100`, filter, f("grade"), f("division"), f("status"), f("bound"), f("after"))
		if err != nil {
			return err
		}
		v["Items"] = items
		v["Labels"] = grades
		values := c.QueryParams()
		v["Filter"] = values
		if len(items) == 100 {
			values.Set("after", items[99].StudentID)
			v["Next"] = "?" + values.Encode()
		}
	case "/admin/import":
		if !post {
			return redirect(c, "/admin/roster")
		}
		return w.importPage(c)
	case "/admin/audit":
		before, err := strconv.ParseInt(f("before"), 10, 64)
		if err != nil {
			before = math.MaxInt64
		}
		items, err := q.GetAudit(ctx, store.GetAuditParams{Filter: filter, BeforeID: before})
		if err != nil {
			return err
		}
		v["Items"] = items
		if len(items) == 100 {
			v["Before"] = items[99].ID
		}
	case "/admin/settings":
		if post {
			mode := f("registration")
			if mode != "open" && mode != "closed" {
				return invalid
			}
			err := w.manage(ctx, key, func(t *change) error {
				if t.user.Role != "dev" {
					return denied
				}
				if err := t.exec("UPDATE settings SET value=$1 WHERE key='registration'", mode); err != nil {
					return err
				}
				return t.audit("registration", "settings", f("reason"), mode)
			})
			if err != nil {
				return err
			}
			return redirect(c, path)
		}
		mode, err := q.GetRegistration(ctx)
		if err != nil {
			return err
		}
		v["Mode"] = mode
	case "/admin/clients":
		if post {
			client := store.Client{ID: f("id"), Name: f("name"), Public: f("public") == "yes", Trusted: f("trusted") == "yes", Enabled: f("enabled") == "yes",
				Scopes: union([]string{"openid"}, c.Request().PostForm["scope"]), Redirects: strings.Fields(f("redirects"))}
			secret, err := w.Client(ctx, key, client, f("rotate") == "yes")
			if err != nil {
				return err
			}
			if secret != "" {
				return w.render(c, 200, "result", page{"Value": secret, "Title": "result.secret"})
			}
			return redirect(c, path)
		}
		items, err := q.Clients(ctx)
		if err != nil {
			return err
		}
		v["Items"] = items
		v["Scopes"] = scopeNames
		client := store.Client{Enabled: true}
		if f("id") != "" {
			client, err = q.GetClient(ctx, f("id"))
			if err != nil {
				return err
			}
		}
		v["Client"] = client
	}
	return w.render(c, 200, path[7:], v)
}

func (w *web) importPage(c echo.Context) error {
	ctx, key := c.Request().Context(), sessionKey(c)
	if id := c.Request().PostForm.Get("preview"); id != "" {
		val, ok := w.previews.Load(id)
		if !ok {
			return expired
		}
		p := val.(Preview)
		if p.Owner != current(c).Sub {
			return denied
		}
		if action := c.Request().PostForm.Get("action"); action == "commit" {
			choices := map[string]string{}
			for _, d := range p.Changes {
				if d.Conflict {
					choices[d.Old.ID] = c.Request().PostForm.Get(d.Old.ID)
				}
			}
			if err := w.Import(ctx, key, p, choices); err != nil {
				return err
			}
		} else if action != "cancel" {
			return invalid
		}
		w.previews.Delete(id)
		return redirect(c, "/admin/roster")
	}
	fh, err := c.FormFile("file")
	if err != nil || fh.Size > 10<<20 {
		return badSheet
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
	p, err := w.Preview(ctx, key, data, strings.ToLower(filepath.Ext(fh.Filename)))
	if err != nil {
		return err
	}
	id := random()
	w.previews.Store(id, p)
	time.AfterFunc(15*time.Minute, func() { w.previews.Delete(id) })
	return w.render(c, 200, "preview", page{"ID": id, "Preview": p, "Path": c.Path()})
}
