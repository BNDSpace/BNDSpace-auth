package auth

import (
	"context"
	"errors"
	"net"
	"net/smtp"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
)

func secret(key string) (string, error) {
	if path := os.Getenv(key + "_FILE"); path != "" {
		b, err := os.ReadFile(path)
		return strings.TrimSpace(string(b)), err
	}
	return os.Getenv(key), nil
}

func Database(ctx context.Context) (*pgxpool.Pool, error) {
	config, err := pgxpool.ParseConfig(os.Getenv("DATABASE_URL"))
	if err != nil {
		return nil, err
	}
	if os.Getenv("PGPASSWORD_FILE") != "" {
		pass, err := secret("PGPASSWORD")
		if err != nil {
			return nil, err
		}
		config.ConnConfig.Password = pass
	}
	return pgxpool.NewWithConfig(ctx, config)
}

func Open(db *pgxpool.Pool) (*Service, error) {
	key, err := secret("APP_SECRET")
	if err != nil || len(key) < 32 {
		return nil, errors.New("APP_SECRET must contain at least 32 bytes")
	}
	opt, err := redis.ParseURL(os.Getenv("REDIS_URL"))
	if err != nil {
		return nil, err
	}
	origin := os.Getenv("ORIGIN")
	if !strings.HasPrefix(origin, "https://") && !strings.HasPrefix(origin, "http://localhost:") {
		return nil, errors.New("ORIGIN must be HTTPS or localhost")
	}
	ttl := 7 * 24 * time.Hour
	if v := os.Getenv("SESSION_TTL"); v != "" {
		ttl, err = time.ParseDuration(v)
		if err != nil || ttl < time.Minute {
			return nil, invalid
		}
	}
	return &Service{DB: db, Redis: redis.NewClient(opt), Secret: key, Origin: origin, TTL: ttl,
		Hydra: Hydra{os.Getenv("HYDRA_ADMIN"), os.Getenv("HYDRA_PUBLIC")}, Send: sendMail}, nil
}

func sendMail(to, body string) error {
	addr, from, user := os.Getenv("SMTP_ADDR"), os.Getenv("SMTP_FROM"), os.Getenv("SMTP_USER")
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	var auth smtp.Auth
	if user != "" {
		auth = smtp.PlainAuth("", user, os.Getenv("SMTP_PASSWORD"), host)
	}
	msg := "From: " + from + "\r\nTo: " + to + "\r\nSubject: BNDSpace Auth\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n" + body + "\r\n"
	return smtp.SendMail(addr, auth, from, []string{to}, []byte(msg))
}
