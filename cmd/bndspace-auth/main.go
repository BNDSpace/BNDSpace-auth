package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"bndspace-auth/internal/accounts"
	"bndspace-auth/internal/app"
	"bndspace-auth/internal/problem"
	"bndspace-auth/internal/store"
)

func main() {
	cmd, help, err := parseCommand(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "bndspace-auth:", err)
		cmd.usage(os.Stderr)
		os.Exit(2)
	}
	if help {
		cmd.usage(os.Stdout)
		return
	}
	if err := run(context.Background(), cmd.name); err != nil {
		if e, ok := err.(inputError); ok {
			fmt.Fprintln(os.Stderr, "bndspace-auth:", e)
		} else {
			// Never print arbitrary database errors containing submitted values.
			slog.Error("Command failed", "type", fmt.Sprintf("%T", err), "message", problem.Message("en", err))
		}
		os.Exit(1)
	}
}

func run(parent context.Context, name string) error {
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
	if name == "migrate" {
		return store.Migrate(ctx, db)
	}
	if name != "serve" {
		directory := accounts.New(store.Open(db))
		return operate(ctx, directory, name, os.Stdin, os.Stdout)
	}
	cfg, err := app.Load()
	if err != nil {
		return err
	}
	defer cfg.Redis.Close()
	if err = cfg.Redis.Ping(ctx).Err(); err != nil {
		return err
	}
	return serve(ctx, app.New(db, cfg))
}
