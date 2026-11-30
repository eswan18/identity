//go:build integration

package httpserver

import (
	"strings"
	"testing"

	"github.com/eswan18/identity/pkg/auth"
)

// The seeding helper is only worth having if the production verifier accepts
// what it writes, and refuses a wrong password for it.
func TestTestPasswordHashIsVerifiedByTheRealVerifier(t *testing.T) {
	hash, err := testPasswordHash("correct horse")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(hash, "$argon2id$v=19$m=8,t=1,p=1$") {
		t.Fatalf("hash = %q", hash)
	}
	ok, err := auth.VerifyPassword("correct horse", hash)
	if err != nil || !ok {
		t.Fatalf("the right password: ok=%v err=%v", ok, err)
	}
	ok, err = auth.VerifyPassword("wrong", hash)
	if err != nil || ok {
		t.Fatalf("a wrong password: ok=%v err=%v", ok, err)
	}
}
