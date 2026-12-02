//go:build integration

package httpserver

import (
	"database/sql"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"time"

	"github.com/eswan18/identity/pkg/db"
)

// seedVerificationToken stores a verification token for user, sent to addr,
// and returns the raw token (what the emailed link carries).
func (s *OAuthFlowSuite) seedVerificationToken(user UserWithPassword, addr string) string {
	s.T().Helper()
	raw := s.mustGenerateAlphanumericString(40)
	s.Require().NoError(s.datastore.Q.CreateEmailToken(s.T().Context(), db.CreateEmailTokenParams{
		UserID:    user.ID,
		TokenHash: hashToken(raw),
		TokenType: tokenTypeVerification,
		ExpiresAt: time.Now().Add(time.Hour),
		Email:     sql.NullString{String: addr, Valid: true},
	}))
	return raw
}

func (s *OAuthFlowSuite) newVerificationUser() UserWithPassword {
	s.T().Helper()
	name := s.mustGenerateAlphanumericString(10)
	return s.mustRegisterUser(name, s.mustGenerateRandomString(16), name+"@example.com")
}

func (s *OAuthFlowSuite) emailVerified(user UserWithPassword) bool {
	s.T().Helper()
	u, err := s.datastore.Q.GetUserByUsername(s.T().Context(), user.Username)
	s.Require().NoError(err)
	return u.EmailVerified
}

func (s *OAuthFlowSuite) postVerify(raw string) *http.Response {
	s.T().Helper()
	resp, err := csrfPostFormLogin(s.T(), s.httpClient, testBaseURL+"/oauth/verify-email", url.Values{"token": {raw}})
	s.Require().NoError(err)
	return resp
}

// TestVerifyEmailLinkOnlyShowsConfirmation: following the emailed link (a
// GET, as a mail scanner would) verifies nothing and spends nothing; it shows
// which address and account the reader is about to confirm.
func (s *OAuthFlowSuite) TestVerifyEmailLinkOnlyShowsConfirmation() {
	user := s.newVerificationUser()
	raw := s.seedVerificationToken(user, user.Email)

	resp, err := s.httpClient.Get(testBaseURL + "/oauth/verify-email?token=" + url.QueryEscape(raw))
	s.Require().NoError(err)
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	s.Equal(http.StatusOK, resp.StatusCode)
	s.Contains(string(body), user.Email)
	s.Contains(string(body), user.Username)
	s.Contains(string(body), `action="/oauth/verify-email"`)
	s.False(s.emailVerified(user), "a GET must not verify")

	// The token is still live: the POST works afterwards.
	post := s.postVerify(raw)
	post.Body.Close()
	s.Equal(http.StatusFound, post.StatusCode)
	s.Equal("/oauth/login?email_verified=true", post.Header.Get("Location"))
	s.True(s.emailVerified(user))
}

// TestVerifyEmailPostIsSingleUse: a second POST with the same token is
// refused.
func (s *OAuthFlowSuite) TestVerifyEmailPostIsSingleUse() {
	user := s.newVerificationUser()
	raw := s.seedVerificationToken(user, user.Email)

	first := s.postVerify(raw)
	first.Body.Close()
	s.Require().Equal(http.StatusFound, first.StatusCode)
	second := s.postVerify(raw)
	second.Body.Close()
	s.Equal(http.StatusBadRequest, second.StatusCode)
}

// TestVerifyEmailLinkCannotVerifyALaterAddress: a link sent to one address
// never verifies another. Here the old link survives an email change (as it
// could when the change's best-effort delete of old links fails), and both the
// confirmation page and the POST refuse it; the account stays unverified.
func (s *OAuthFlowSuite) TestVerifyEmailLinkCannotVerifyALaterAddress() {
	user := s.newVerificationUser()
	raw := s.seedVerificationToken(user, user.Email) // the attacker's own address

	victim := fmt.Sprintf("victim-%s@example.com", s.mustGenerateAlphanumericString(8))
	s.Require().NoError(s.datastore.Q.UpdateUserEmail(s.T().Context(), db.UpdateUserEmailParams{
		ID:    user.ID,
		Email: victim,
	}))

	resp, err := s.httpClient.Get(testBaseURL + "/oauth/verify-email?token=" + url.QueryEscape(raw))
	s.Require().NoError(err)
	resp.Body.Close()
	s.Equal(http.StatusBadRequest, resp.StatusCode)

	post := s.postVerify(raw)
	post.Body.Close()
	s.Equal(http.StatusBadRequest, post.StatusCode)
	s.False(s.emailVerified(user), "a link for the old address must not verify the new one")

	// And it is spent: changing the address back doesn't revive it.
	s.Require().NoError(s.datastore.Q.UpdateUserEmail(s.T().Context(), db.UpdateUserEmailParams{
		ID:    user.ID,
		Email: user.Email,
	}))
	again := s.postVerify(raw)
	again.Body.Close()
	s.Equal(http.StatusBadRequest, again.StatusCode)
}

// TestVerifyEmailAddressMatchIsCaseInsensitive: emails are citext, so a link
// sent to Alice@Example.com verifies alice@example.com.
func (s *OAuthFlowSuite) TestVerifyEmailAddressMatchIsCaseInsensitive() {
	user := s.newVerificationUser()
	raw := s.seedVerificationToken(user, "UPPER-"+user.Email)
	s.Require().NoError(s.datastore.Q.UpdateUserEmail(s.T().Context(), db.UpdateUserEmailParams{
		ID:    user.ID,
		Email: "upper-" + user.Email,
	}))
	post := s.postVerify(raw)
	post.Body.Close()
	s.Equal(http.StatusFound, post.StatusCode)
	s.True(s.emailVerified(user))
}

// TestSendVerificationEmailRecordsAddress: tokens the server issues carry
// the address they were mailed to.
func (s *OAuthFlowSuite) TestSendVerificationEmailRecordsAddress() {
	user := s.newVerificationUser()
	s.Require().NoError(s.server.sendVerificationEmail(s.T().Context(), user.ID, user.Email, user.Username))
	s.assertRowCount("auth_email_tokens", "token_type = 'verification' AND email = $1", user.Email, 1)
}

// TestVerifyEmailInAFreshBrowser is the real reader's path: a browser with no
// cookies opens the emailed link, and the page's own form (its csrf_token
// field and the cookie it set) is what verifies. A POST without that token is
// refused.
func (s *OAuthFlowSuite) TestVerifyEmailInAFreshBrowser() {
	user := s.newVerificationUser()
	raw := s.seedVerificationToken(user, user.Email)

	bare, err := http.PostForm(testBaseURL+"/oauth/verify-email", url.Values{"token": {raw}})
	s.Require().NoError(err)
	bare.Body.Close()
	s.Equal(http.StatusForbidden, bare.StatusCode, "no CSRF token, no verification")
	s.False(s.emailVerified(user))

	browser := s.newBrowser()
	resp, err := browser.Get(testBaseURL + "/oauth/verify-email?token=" + url.QueryEscape(raw))
	s.Require().NoError(err)
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	s.Require().Equal(http.StatusOK, resp.StatusCode)
	s.Equal("no-store", resp.Header.Get("Cache-Control"))
	m := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`).FindSubmatch(body)
	s.Require().NotNil(m, "the page's form carries a csrf_token")

	post, err := browser.PostForm(testBaseURL+"/oauth/verify-email", url.Values{
		"token": {raw}, "csrf_token": {string(m[1])},
	})
	s.Require().NoError(err)
	post.Body.Close()
	s.Equal(http.StatusFound, post.StatusCode)
	s.True(s.emailVerified(user))
}

// TestVerifyEmailUnboundTokenIsInvalid: a token with no recorded address (one
// a pod on the previous release issued during the deploy) verifies nothing
// and is called invalid, not "address changed".
func (s *OAuthFlowSuite) TestVerifyEmailUnboundTokenIsInvalid() {
	user := s.newVerificationUser()
	raw := s.mustGenerateAlphanumericString(40)
	s.Require().NoError(s.datastore.Q.CreateEmailToken(s.T().Context(), db.CreateEmailTokenParams{
		UserID:    user.ID,
		TokenHash: hashToken(raw),
		TokenType: tokenTypeVerification,
		ExpiresAt: time.Now().Add(time.Hour),
	}))

	resp, err := s.httpClient.Get(testBaseURL + "/oauth/verify-email?token=" + url.QueryEscape(raw))
	s.Require().NoError(err)
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	s.Equal(http.StatusBadRequest, resp.StatusCode)
	s.Contains(string(body), "Invalid or Expired Link")

	post := s.postVerify(raw)
	body, _ = io.ReadAll(post.Body)
	post.Body.Close()
	s.Equal(http.StatusBadRequest, post.StatusCode)
	s.Contains(string(body), "Invalid or Expired Link")
	s.False(s.emailVerified(user))
}

// TestChangeEmailBindsLinkToNewAddress: changing the email through the
// account page sends a link bound to the new address and removes the old
// address's links.
func (s *OAuthFlowSuite) TestChangeEmailBindsLinkToNewAddress() {
	name := s.mustGenerateAlphanumericString(10)
	password := s.mustGenerateAlphanumericString(16)
	user := s.mustRegisterUser(name, password, name+"@example.com")
	s.seedVerificationToken(user, user.Email)

	browser := s.mustLoginAsUser(name, password)
	csrfToken, _ := fetchCSRFToken(s.T(), browser, testBaseURL+"/oauth/login")
	newEmail := fmt.Sprintf("new-%s@example.com", s.mustGenerateAlphanumericString(8))
	resp := s.postForm(browser, testBaseURL+"/oauth/change-email", url.Values{
		"new_email": {newEmail}, "password": {password}, "csrf_token": {csrfToken},
	})
	resp.Body.Close()
	s.Require().Less(resp.StatusCode, 400, "change-email should succeed")

	s.assertRowCount("auth_email_tokens", "token_type = 'verification' AND user_id = $1", user.ID, 1)
	s.assertRowCount("auth_email_tokens", "token_type = 'verification' AND email = $1", newEmail, 1)
}
