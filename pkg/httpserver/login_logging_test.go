package httpserver

import (
	"bytes"
	"context"
	"database/sql"
	"log"
	"net/url"
	"strings"
	"testing"

	"github.com/eswan18/identity/pkg/auth"
	"github.com/eswan18/identity/pkg/db"
	"github.com/google/uuid"
)

func captureStdLog(t *testing.T, fn func()) string {
	t.Helper()
	var buf bytes.Buffer
	oldOutput, oldFlags := log.Writer(), log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	defer func() {
		log.SetOutput(oldOutput)
		log.SetFlags(oldFlags)
	}()
	fn()
	return buf.String()
}

// TestValidateCredentials_DoesNotLogTypedUsername: a user who types their
// password into the username box would put it in the logs, and a typed string
// with newlines forges log lines. A failed login logs the user's ID when the
// account exists and nothing typed when it does not.
func TestValidateCredentials_DoesNotLogTypedUsername(t *testing.T) {
	s := newHermeticTestServer(t)
	const typed = "hunter2-my-password\n[ERROR] forged line"

	t.Run("unknown user", func(t *testing.T) {
		notFound := func(context.Context, string) (db.AuthUser, error) { return db.AuthUser{}, sql.ErrNoRows }
		logged := captureStdLog(t, func() {
			if _, err := s.doValidateCredentials(context.Background(), typed, "pw", notFound); err != ErrInvalidCredentials {
				t.Fatalf("err = %v, want ErrInvalidCredentials", err)
			}
		})
		if strings.Contains(logged, "hunter2") || strings.Contains(logged, "forged") {
			t.Fatalf("the typed username reached the log: %q", logged)
		}
	})

	t.Run("wrong password", func(t *testing.T) {
		hash, err := auth.HashPassword("the-real-password")
		if err != nil {
			t.Fatal(err)
		}
		id := uuid.New()
		found := func(context.Context, string) (db.AuthUser, error) {
			return db.AuthUser{ID: id, Username: typed, PasswordHash: hash}, nil
		}
		logged := captureStdLog(t, func() {
			if _, err := s.doValidateCredentials(context.Background(), typed, "wrong", found); err != ErrInvalidCredentials {
				t.Fatalf("err = %v, want ErrInvalidCredentials", err)
			}
		})
		if strings.Contains(logged, "hunter2") || strings.Contains(logged, "forged") {
			t.Fatalf("the typed username reached the log: %q", logged)
		}
		if !strings.Contains(logged, id.String()) {
			t.Fatalf("a failed login for an existing user should log the user ID; got %q", logged)
		}
	})
}

// TestRedactedRequestPath_RedactsOAuthSecrets: r.FormValue reads the query
// string too, so a client that sends a secret as a query parameter must not
// get it written to the access log. Redaction is by allow-list, so every form
// field name, and a name no form has yet, is redacted.
func TestRedactedRequestPath_RedactsOAuthSecrets(t *testing.T) {
	for _, key := range []string{"client_secret", "code", "code_verifier", "refresh_token",
		"access_token", "id_token_hint", "password", "token", "pending",
		"current_password", "new_password", "confirm_password", "username", "new_username",
		"email", "new_email", "login_hint", "authorize_query", "some_future_field"} {
		u, err := url.Parse("/oauth/token?grant_type=x&" + key + "=s3cret-value")
		if err != nil {
			t.Fatal(err)
		}
		got := redactedRequestPath(u)
		if strings.Contains(got, "s3cret-value") {
			t.Errorf("%s leaked into the access log: %q", key, got)
		}
		if !strings.Contains(got, key+"=REDACTED") || !strings.Contains(got, "grant_type=x") {
			t.Errorf("%s: want the key kept as REDACTED and other params preserved, got %q", key, got)
		}
	}

	// Repeated keys are all redacted.
	u, _ := url.Parse("/oauth/token?password=one&password=two")
	if got := redactedRequestPath(u); strings.Contains(got, "one") || strings.Contains(got, "two") {
		t.Errorf("a repeated secret key leaked: %q", got)
	}

	// A query Go cannot parse skips the bad pair, so a secret in it would go
	// unseen; such a query is redacted whole.
	u, _ = url.Parse("/oauth/reset-password?token=s3cret-value;x=1")
	if got := redactedRequestPath(u); strings.Contains(got, "s3cret-value") {
		t.Errorf("an unparseable query leaked its secret: %q", got)
	}

	// The allow-listed OAuth parameters stay readable.
	raw := "/oauth/authorize?client_id=app&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=code&scope=openid&state=xyz&prompt=consent&error=access_denied"
	u, _ = url.Parse(raw)
	if got := redactedRequestPath(u); got != raw {
		t.Errorf("allow-listed params should be logged unchanged: got %q, want %q", got, raw)
	}
}
