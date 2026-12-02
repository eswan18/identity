//go:build integration

package httpserver

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/eswan18/identity/pkg/config"
	"github.com/eswan18/identity/pkg/email"
	"github.com/eswan18/identity/pkg/storage"
)

// recordingSender keeps every message it is asked to send.
type recordingSender struct {
	mu   sync.Mutex
	sent []email.Message
}

func (r *recordingSender) Send(_ context.Context, msg email.Message) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sent = append(r.sent, msg)
	return nil
}

func (r *recordingSender) recipients() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, 0, len(r.sent))
	for _, m := range r.sent {
		out = append(out, m.To)
	}
	return out
}

// newMailRecordingServer builds a Server on the suite's database whose mail is
// captured, for calling handlers directly. It is never Run.
func (s *OAuthFlowSuite) newMailRecordingServer() (*Server, *recordingSender) {
	rec := &recordingSender{}
	srv := New(&config.Config{
		HTTPAddress:   ":0",
		JWTPrivateKey: testJWTPrivateKey,
		JWTIssuer:     "http://localhost:8080",
	}, s.datastore, rec, storage.NewLogStorage())
	return srv, rec
}

// TestForgotMailGoesToStoredAddress: the email lookup is case-insensitive
// (citext), so the address typed into the form need not be the address on the
// account. Mail must go to the stored address, never to the typed string --
// otherwise a string that merely folds to a victim's address (e.g. via
// Unicode case folding) receives the victim's reset link or username.
func (s *OAuthFlowSuite) TestForgotMailGoesToStoredAddress() {
	username := s.mustGenerateAlphanumericString(12)
	stored := strings.ToLower(username) + "@example.com"
	s.mustRegisterUser(username, s.mustGenerateRandomString(16), stored)
	typed := strings.ToUpper(stored)

	for _, path := range []string{"/oauth/forgot-password", "/oauth/forgot-username"} {
		s.Run(path, func() {
			srv, rec := s.newMailRecordingServer()
			form := url.Values{"email": {typed}}
			req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			w := httptest.NewRecorder()
			if path == "/oauth/forgot-password" {
				srv.HandleForgotPasswordPost(w, req)
			} else {
				srv.HandleForgotUsernamePost(w, req)
			}
			s.Require().Equal(http.StatusOK, w.Code)

			s.Require().Eventually(func() bool { return len(rec.recipients()) == 1 },
				5*time.Second, 20*time.Millisecond, "the background send should happen")
			s.Equal([]string{stored}, rec.recipients(),
				"mail must go to the address on the account, not the typed one")
		})
	}
}
