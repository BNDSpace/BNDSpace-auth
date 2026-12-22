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
