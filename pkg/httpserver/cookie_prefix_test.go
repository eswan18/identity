package httpserver

import (
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/eswan18/identity/pkg/config"
	"github.com/eswan18/identity/pkg/db"
	"github.com/eswan18/identity/pkg/email"
	"github.com/eswan18/identity/pkg/storage"
	"github.com/eswan18/identity/pkg/store"
)

// newSecureHermeticTestServer is newHermeticTestServer reached over HTTPS, so
// isSecureContext is true.
func newSecureHermeticTestServer(t *testing.T) *Server {
	t.Helper()
	sqlDB, err := sql.Open("pgx", "postgres://user:pass@127.0.0.1:1/db?sslmode=disable")
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	t.Cleanup(func() { sqlDB.Close() })
	ds := &store.Store{DB: sqlDB, Q: db.New(sqlDB)}
	cfg := &config.Config{
		JWTPrivateKey: testJWTECPrivateKey,
		JWTIssuer:     "https://identity.example.com",
	}
	return New(cfg, ds, email.NewLogSender(), storage.NewLogStorage())
}

// assertHostPrefixed checks the browser's rules for a __Host- cookie: Secure,
// Path=/ and no Domain. A cookie that breaks one is dropped by the browser.
func assertHostPrefixed(t *testing.T, c *http.Cookie, wantName string) {
	t.Helper()
	if c.Name != wantName {
		t.Fatalf("cookie name = %q, want %q", c.Name, wantName)
	}
	if !c.Secure || c.Path != "/" || c.Domain != "" {
		t.Fatalf("__Host- cookie needs Secure, Path=/ and no Domain; got Secure=%v Path=%q Domain=%q",
			c.Secure, c.Path, c.Domain)
	}
}

func onlyCookie(t *testing.T, rec *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("expected exactly one Set-Cookie, got %+v", cookies)
	}
	return cookies[0]
}

// TestCookieNames_SecureContextUsesHostPrefix: over HTTPS the session and CSRF
// cookies carry the __Host- prefix, so a sibling host cannot plant them.
func TestCookieNames_SecureContextUsesHostPrefix(t *testing.T) {
	s := newSecureHermeticTestServer(t)

	rec := httptest.NewRecorder()
	s.setSessionCookie(rec, Session{ID: "sid", ExpiresAt: time.Now().Add(time.Hour)})
	assertHostPrefixed(t, onlyCookie(t, rec), "__Host-session_id")

	rec = httptest.NewRecorder()
	s.ensureCSRFToken(rec, httptest.NewRequest(http.MethodGet, "/oauth/login", nil))
	assertHostPrefixed(t, onlyCookie(t, rec), "__Host-csrf_token")

	// Logout clears the prefixed cookie, not the plain one.
	rec = httptest.NewRecorder()
	s.HandleLogout(rec, httptest.NewRequest(http.MethodPost, "/oauth/logout", nil))
	cleared := onlyCookie(t, rec)
	assertHostPrefixed(t, cleared, "__Host-session_id")
	if cleared.MaxAge >= 0 {
		t.Fatalf("logout should expire the session cookie, got MaxAge=%d", cleared.MaxAge)
	}
}

// TestCookieNames_PlainHTTPKeepsPlainNames: browsers reject __Host- cookies
// over plain http, so local development keeps the unprefixed names.
func TestCookieNames_PlainHTTPKeepsPlainNames(t *testing.T) {
	s := newHermeticTestServer(t)

	rec := httptest.NewRecorder()
	s.setSessionCookie(rec, Session{ID: "sid", ExpiresAt: time.Now().Add(time.Hour)})
	if got := onlyCookie(t, rec).Name; got != "session_id" {
		t.Fatalf("session cookie name over http = %q, want session_id", got)
	}

	rec = httptest.NewRecorder()
	s.ensureCSRFToken(rec, httptest.NewRequest(http.MethodGet, "/oauth/login", nil))
	if got := onlyCookie(t, rec).Name; got != "csrf_token" {
		t.Fatalf("csrf cookie name over http = %q, want csrf_token", got)
	}
}

// TestCookieNames_SecureContextIgnoresUnprefixed: over HTTPS an unprefixed
// cookie -- the kind a sibling host can toss -- is neither a session nor a
// CSRF token.
func TestCookieNames_SecureContextIgnoresUnprefixed(t *testing.T) {
	s := newSecureHermeticTestServer(t)

	req := httptest.NewRequest(http.MethodGet, "/oauth/account-settings", nil)
	req.AddCookie(&http.Cookie{Name: "session_id", Value: "planted"})
	if _, err := s.getSessionFromCookie(req); !errors.Is(err, http.ErrNoCookie) {
		t.Fatalf("an unprefixed session cookie must be ignored over https, got err=%v", err)
	}

	post := func(cookieName string) int {
		req := httptest.NewRequest(http.MethodPost, "/oauth/change-password",
			strings.NewReader("csrf_token=tok&foo=bar"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(&http.Cookie{Name: cookieName, Value: "tok"})
		reached := false
		rec := httptest.NewRecorder()
		s.csrfMiddleware(okHandler(&reached)).ServeHTTP(rec, req)
		return rec.Code
	}
	if code := post("csrf_token"); code != http.StatusForbidden {
		t.Fatalf("an unprefixed csrf cookie must not satisfy the check over https, got %d", code)
	}
	if code := post("__Host-csrf_token"); code != http.StatusOK {
		t.Fatalf("the prefixed csrf cookie should satisfy the check, got %d", code)
	}
}
