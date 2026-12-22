package auth

import (
	"testing"

	"bndspace-auth/internal/accounts"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestCredentials(t *testing.T) {
	if accounts.ValidNickname("root") || accounts.ValidNickname("12345678") || accounts.ValidNickname("alias@test.net") || !accounts.ValidNickname("七班_12") {
		t.Fatal("nickname")
	}
	if _, err := passwordHash("short"); err == nil {
		t.Fatal("short password")
	}
	h, err := passwordHash("合格密码八个汉字")
	check(t, err)
	if !matches(h, "合格密码八个汉字") || matches(h, "wrong") || matches("invalid", "wrong") {
		t.Fatal("password verification")
	}
}
