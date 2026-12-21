package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"os/user"
	"strings"
	"syscall"
	"time"

	"bndspace-auth/internal/admin"
	"bndspace-auth/internal/app"
	"bndspace-auth/internal/auth"
	"bndspace-auth/internal/i18n"
	"bndspace-auth/internal/problem"
	"bndspace-auth/internal/store"
	"bndspace-auth/internal/web"
	"golang.org/x/term"
)

func main() {
	locale := i18n.Environment(os.Getenv("LANG"))
	if err := run(i18n.With(context.Background(), locale)); err != nil {
		// Never print arbitrary database errors containing submitted values.
		slog.Error(locale.Text("ops.failure"), "type", fmt.Sprintf("%T", err), "message", problem.Message(locale, err))
		os.Exit(1)
	}
}

func run(parent context.Context) error {
	ctx, cancel := signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
	defer cancel()
	db, err := app.Database(ctx)
	if err != nil {
		return err
	}
	defer db.Close()
	if err = db.Ping(ctx); err != nil {
		return err
	}
	cmd := "serve"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	if cmd == "migrate" {
		return store.Migrate(ctx, db)
	}
	cfg, err := app.Load()
	if err != nil {
		return err
	}
	defer cfg.Redis.Close()
	s := app.New(db, cfg)
	if cmd != "serve" {
		return operate(ctx, s, cmd)
	}
	if err = cfg.Redis.Ping(ctx).Err(); err != nil {
		return err
	}
	go s.Worker(ctx)
	server := &http.Server{Addr: ":8080", Handler: web.New(s), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 40 * time.Second, IdleTimeout: 60 * time.Second, WriteTimeout: 90 * time.Second}
	go func() {
		<-ctx.Done()
		shutdown, done := context.WithTimeout(context.Background(), 15*time.Second)
		defer done()
		server.Shutdown(shutdown)
	}()
	slog.Info("bndspace-auth 已启动", "origin", s.Origin)
	if err = server.ListenAndServe(); errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
func operate(ctx context.Context, s *app.App, cmd string) error {
	reader := bufio.NewReader(os.Stdin)
	read := func(prompt string) string {
		fmt.Print(i18n.From(ctx).Text(prompt) + " > ")
		v, _ := reader.ReadString('\n')
		return strings.TrimSpace(v)
	}
	operator := fmt.Sprintf("uid=%d", os.Getuid())
	if u, err := user.Current(); err == nil && u.Username != "" {
		operator += "/" + u.Username
	}
	who := read("ops.who")
	if who == "" {
		return errors.New("missing operator")
	}
	operator += "/" + who
	switch cmd {
	case "bootstrap-dev":
		in := auth.Registration{Nick: read("nickname"), Name: read("name"), Email: read("email")}
		fmt.Print(i18n.From(ctx).Text("password") + " > ")
		pass, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Println()
		if err != nil {
			return err
		}
		in.Password = string(pass)
		return s.Auth.Bootstrap(ctx, operator, in)
	case "grant-dev", "revoke-dev":
		return s.Admin.OperatorRole(ctx, operator, read("ops.target"), read("reason"), cmd == "grant-dev")
	case "invite-dev":
		in := admin.Invite{Identity: read("ops.identity"), Email: read("email"), Role: "dev"}
		if in.Identity == "staff" {
			in.Name = read("name")
		}
		in.Reason = read("reason")
		return s.Admin.InviteDev(ctx, operator, in)
	default:
		fmt.Println("serve | migrate | bootstrap-dev | grant-dev | revoke-dev | invite-dev")
		return errors.New("unknown command")
	}
}
