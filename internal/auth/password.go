package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"strings"
	"unicode/utf8"

	"bndspace-auth/internal/problem"

	"golang.org/x/crypto/argon2"
)

const phc = "$argon2id$v=19$m=65536,t=3,p=2$"

var work = make(chan struct{}, 4)

func derive(p string, salt []byte) []byte {
	work <- struct{}{}
	defer func() { <-work }()
	return argon2.IDKey([]byte(p), salt, 3, 65536, 2, 32)
}

func passwordHash(p string) (string, error) {
	if n := utf8.RuneCountInString(p); n < 8 || n > 128 || !utf8.ValidString(p) {
		return "", problem.Key("errors.password")
	}
	salt := make([]byte, 16)
	rand.Read(salt)
	return phc + base64.RawStdEncoding.EncodeToString(salt) + "$" + base64.RawStdEncoding.EncodeToString(derive(p, salt)), nil
}

func matches(encoded, p string) bool {
	rest, ok := strings.CutPrefix(encoded, phc)
	if !ok || len(p) > 512 {
		return false
	}
	a, b, ok := strings.Cut(rest, "$")
	if !ok {
		return false
	}
	salt, err := base64.RawStdEncoding.Strict().DecodeString(a)
	if err != nil || len(salt) != 16 {
		return false
	}
	hash, err := base64.RawStdEncoding.Strict().DecodeString(b)
	if err != nil || len(hash) != 32 {
		return false
	}
	return subtle.ConstantTimeCompare(derive(p, salt), hash) == 1
}
