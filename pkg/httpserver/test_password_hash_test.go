//go:build integration

package httpserver

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"

	"golang.org/x/crypto/argon2"
)

// testPasswordHash returns an argon2id hash of password in the format
// auth.HashPassword writes, made with the smallest parameters argon2 allows.
//
// It is for seeding a user straight into the database. auth.HashPassword
// costs what production needs it to cost (64 MB, three passes), and so does
// each later sign-in as that user, because auth.VerifyPassword uses the
// parameters stored in the hash. That was about 95% of the integration
// suite's CPU time, spent proving nothing: these tests are about what the
// server does around a password, not about how hard the password is to
// guess. A hash made here is cheap to make and cheap to verify, and it goes
// through the same VerifyPassword as any other.
//
// Hashing at production strength is still tested where it belongs: by
// pkg/auth's own tests, and by every test here that creates an account
// through the registration endpoint, which calls auth.HashPassword itself.
// Use this only to seed; never to stand in for the code under test.
func testPasswordHash(password string) (string, error) {
	const (
		memory      = 8 // KiB: argon2's floor of 8 per thread
		iterations  = 1
		parallelism = 1
		keyLength   = 32
	)
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	hash := argon2.IDKey([]byte(password), salt, iterations, memory, parallelism, keyLength)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, memory, iterations, parallelism,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(hash)), nil
}
