package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"bndspace-auth/internal/app"
	"bndspace-auth/internal/web"
)

func serve(ctx context.Context, s *app.App) error {
	go s.Worker(ctx)
	server := &http.Server{
		Addr:              ":8080",
		Handler:           web.New(s),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       40 * time.Second,
		IdleTimeout:       60 * time.Second,
		WriteTimeout:      90 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutdown, done := context.WithTimeout(context.Background(), 15*time.Second)
		defer done()
		server.Shutdown(shutdown)
	}()
	slog.Info("bndspace-auth started", "origin", s.Origin)
	if err := server.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
