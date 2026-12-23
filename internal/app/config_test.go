package app

import "testing"

func TestInvitationDependencies(t *testing.T) {
	for _, key := range []string{"REDIS_URL", "APP_SECRET_FILE", "APP_SECRET", "SESSION_TTL", "HYDRA_ADMIN", "HYDRA_PUBLIC"} {
		t.Setenv(key, "invalid")
	}
	t.Setenv("ORIGIN", "https://example.org")
	t.Setenv("SMTP_ADDR", "mail:1025")
	t.Setenv("SMTP_FROM", "accounts@localhost")
	mail, err := LoadMail()
	if err != nil || mail.Origin != "https://example.org" || mail.Send == nil {
		t.Fatalf("mail setup: %v", err)
	}
	if _, err = Load(); err == nil {
		t.Fatal("serve accepted incomplete configuration")
	}
	for _, key := range []string{"ORIGIN", "SMTP_ADDR", "SMTP_FROM"} {
		t.Run(key, func(t *testing.T) {
			t.Setenv(key, "")
			if _, err := LoadMail(); err == nil {
				t.Errorf("missing %s was accepted", key)
			}
		})
	}
}

func TestIPLimit(t *testing.T) {
	t.Setenv("APP_SECRET", "0123456789abcdef0123456789abcdef")
	t.Setenv("REDIS_URL", "redis://localhost:6379/0")
	t.Setenv("ORIGIN", "https://example.org")
	t.Setenv("SMTP_ADDR", "mail:1025")
	t.Setenv("SMTP_FROM", "accounts@localhost")
	for value, want := range map[string]int{"": 3000, "0": 0, "50": 50, "-1": -1, "many": -1} {
		t.Setenv("IP_RATE_LIMIT", value)
		c, err := Load()
		if want < 0 {
			if err == nil {
				t.Errorf("%q was accepted", value)
			}
		} else if err != nil || c.IPLimit != want {
			t.Errorf("%q: %v", value, err)
		}
	}
}
