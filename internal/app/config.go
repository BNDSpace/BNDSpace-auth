package app

import (
	"context"
	"errors"
	"net"
	"net/smtp"
	"os"
	"strconv"
	"strings"
	"time"

	"bndspace-auth/internal/oauth/hydra"
	"bndspace-auth/internal/problem"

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

type Config struct {
	Mail
	Secret string
	TTL    time.Duration
	// IPLimit is the number of requests per minute from one address. Zero turns it off.
	IPLimit int
	Redis   *redis.Client
	Hydra   *hydra.Client
}

func Load() (*Config, error) {
	key, err := secret("APP_SECRET")
	if err != nil || len(key) < 32 {
		return nil, errors.New("APP_SECRET must contain at least 32 bytes")
	}
	opt, err := redis.ParseURL(os.Getenv("REDIS_URL"))
	if err != nil {
		return nil, err
	}
	mail, err := LoadMail()
	if err != nil {
		return nil, err
	}
	ttl := 7 * 24 * time.Hour
	if v := os.Getenv("SESSION_TTL"); v != "" {
		ttl, err = time.ParseDuration(v)
		if err != nil || ttl < time.Minute {
			return nil, problem.Invalid
		}
	}

	// A whole campus can share one address, so the default leaves room for a
	// few hundred sign-ins a minute.
	limit := 3000
	if v := os.Getenv("IP_RATE_LIMIT"); v != "" {
		limit, err = strconv.Atoi(v)
		if err != nil || limit < 0 {
			return nil, errors.New("IP_RATE_LIMIT must be a whole number, or 0 to turn it off")
		}
	}

	return &Config{IPLimit: limit, Redis: redis.NewClient(opt), Secret: key, Mail: mail, TTL: ttl,
		Hydra: &hydra.Client{Admin: os.Getenv("HYDRA_ADMIN"), Public: os.Getenv("HYDRA_PUBLIC")}}, nil
}

type Mail struct {
	Origin string
	Send   func(to, body string) error
}

// LoadMail is shared by serve and invite-dev. Validate the delivery settings
// before creating a pending invitation.
func LoadMail() (Mail, error) {
	origin := os.Getenv("ORIGIN")
	if !strings.HasPrefix(origin, "https://") && !strings.HasPrefix(origin, "http://localhost:") {
		return Mail{}, errors.New("ORIGIN must be HTTPS or localhost")
	}
	addr, from, user := os.Getenv("SMTP_ADDR"), os.Getenv("SMTP_FROM"), os.Getenv("SMTP_USER")
	host, port, err := net.SplitHostPort(addr)
	if err != nil || host == "" || port == "" || from == "" {
		return Mail{}, errors.New("SMTP_ADDR and SMTP_FROM are required")
	}
	var auth smtp.Auth
	if user != "" {
		auth = smtp.PlainAuth("", user, os.Getenv("SMTP_PASSWORD"), host)
	}
	return Mail{Origin: origin, Send: func(to, body string) error {
		msg := "From: " + from + "\r\nTo: " + to + "\r\nSubject: BNDSpace Auth\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n" + body + "\r\n"
		return smtp.SendMail(addr, auth, from, []string{to}, []byte(msg))
	}}, nil
}
