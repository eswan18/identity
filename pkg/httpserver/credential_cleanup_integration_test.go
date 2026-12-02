//go:build integration

package httpserver

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"time"

	"github.com/eswan18/identity/pkg/db"
	"github.com/eswan18/identity/pkg/mfa"
)

// When a credential changes or an account closes, every outstanding credential
// that should die, dies (endCredentials). These run against the real server and
// database; each names what survived before the change.

// signedIn reports whether browser still has a session: account settings
// renders for a session and redirects to login without one.
func (s *OAuthFlowSuite) signedIn(browser *http.Client) bool {
	s.T().Helper()
	resp, err := browser.Get(testBaseURL + "/oauth/account-settings")
	s.Require().NoError(err)
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		return true
	case http.StatusFound:
		s.Require().Contains(resp.Header.Get("Location"), "/oauth/login")
		return false
	}
	s.Require().Failf("unexpected status", "account settings answered %d", resp.StatusCode)
	return false
}

// post submits a CSRF-protected form from browser and returns the status and body.
func (s *OAuthFlowSuite) postAccountForm(browser *http.Client, path string, form url.Values) (int, string) {
	s.T().Helper()
	resp, err := csrfPostFormLogin(s.T(), browser, testBaseURL+path, form)
	s.Require().NoError(err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	s.Require().NoError(err)
	return resp.StatusCode, string(body)
}

// mustCredentialUser registers a user whose username can't collide with the
// passwords the tests choose (auth.ValidatePassword refuses one containing it).
func (s *OAuthFlowSuite) mustCredentialUser() UserWithPassword {
	s.T().Helper()
	username := s.mustGenerateAlphanumericString(12)
	return s.mustRegisterUser(username, "Orig-"+s.mustGenerateRandomString(16), username+"@example.com")
}

// mustTrustedCodeClient registers a trusted client, so an exchanged code needs
// no consent: a code that fails to exchange fails because the code is gone.
func (s *OAuthFlowSuite) mustTrustedCodeClient() db.OauthClient {
	s.T().Helper()
	return s.mustRegisterOAuthClient(db.CreateOAuthClientParams{
		ClientID:        s.mustGenerateRandomString(8),
		Name:            s.mustGenerateRandomString(8),
		RedirectUris:    []string{testBaseURL + "/callback"},
		AllowedScopes:   []string{"openid", "profile", "email"},
		DefaultResource: testResource(testBaseURL),
		Trusted:         true,
	})
}

// mustInsertCode stores an unexchanged authorization code for user, as
// authorize would have issued it to whoever held a session then.
func (s *OAuthFlowSuite) mustInsertCode(client db.OauthClient, user UserWithPassword) (string, StateAndCodeVerifier) {
	s.T().Helper()
	scv := s.mustCreateStateAndCodeVerifier()
	code := s.mustGenerateRandomString(32)
	s.Require().NoError(s.datastore.Q.InsertAuthorizationCode(s.T().Context(), db.InsertAuthorizationCodeParams{
		Code:                code,
		UserID:              user.ID,
		ClientID:            client.ID,
		RedirectUri:         client.RedirectUris[0],
		Scope:               []string{"openid"},
		CodeChallenge:       sql.NullString{String: scv.CodeChallenge, Valid: true},
		CodeChallengeMethod: sql.NullString{String: scv.CodeChallengeMethod, Valid: true},
		ExpiresAt:           time.Now().Add(10 * time.Minute),
		Resource:            client.DefaultResource,
	}))
	return code, scv
}

// exchangeCode redeems a code at the token endpoint (directly, so the rate
// limiter plays no part) and returns the status and OAuth error code.
func (s *OAuthFlowSuite) exchangeCode(client db.OauthClient, code string, scv StateAndCodeVerifier) (int, string) {
	s.T().Helper()
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {client.RedirectUris[0]},
		"client_id":     {client.ClientID},
		"code_verifier": {scv.CodeVerifier},
	}
	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	s.server.HandleOauthToken(rec, req)
	if rec.Code == http.StatusOK {
		return rec.Code, ""
	}
	var body map[string]string
	s.Require().NoError(json.Unmarshal(rec.Body.Bytes(), &body))
	return rec.Code, body["error"]
}

// mustInsertResetToken stores a password reset link for user, as
// /oauth/forgot-password would have mailed it, and returns the raw token.
func (s *OAuthFlowSuite) mustInsertResetToken(user UserWithPassword) string {
	s.T().Helper()
	raw, hash, err := generateResetToken()
	s.Require().NoError(err)
	s.Require().NoError(s.datastore.Q.CreatePasswordResetToken(s.T().Context(), db.CreatePasswordResetTokenParams{
		UserID: user.ID, TokenHash: hash, ExpiresAt: time.Now().Add(time.Hour),
	}))
	return raw
}

// resetPassword uses a reset link and returns the status.
func (s *OAuthFlowSuite) resetPassword(rawToken, newPassword string) int {
	s.T().Helper()
	status, _ := s.postAccountForm(s.newBrowser(), "/oauth/reset-password", url.Values{
		"token":            {rawToken},
		"new_password":     {newPassword},
		"confirm_password": {newPassword},
	})
	return status
}

func (s *OAuthFlowSuite) resetTokenCount(user UserWithPassword) int {
	s.T().Helper()
	var n int
	s.Require().NoError(s.datastore.DB.QueryRowContext(s.T().Context(),
		`SELECT count(*) FROM auth_email_tokens WHERE user_id = $1 AND token_type = 'password_reset'`,
		user.ID).Scan(&n))
	return n
}

func (s *OAuthFlowSuite) changePassword(browser *http.Client, user UserWithPassword) string {
	s.T().Helper()
	newPassword := "Changed-" + s.mustGenerateRandomString(16)
	status, _ := s.postAccountForm(browser, "/oauth/change-password", url.Values{
		"current_password": {user.Password},
		"new_password":     {newPassword},
		"confirm_password": {newPassword},
	})
	s.Require().Equal(http.StatusFound, status, "password change should succeed")
	return newPassword
}

// TestResetLinkDiesOnCredentialChange: a reset link mailed before a password
// change, an email change or another reset must not work after it. Before, it
// stayed good for the rest of its hour.
func (s *OAuthFlowSuite) TestResetLinkDiesOnCredentialChange() {
	s.Run("password change", func() {
		user := s.mustCredentialUser()
		link := s.mustInsertResetToken(user)
		s.changePassword(s.mustSignInAs(user), user)

		s.Zero(s.resetTokenCount(user))
		s.Equal(http.StatusBadRequest, s.resetPassword(link, "Attacker-"+s.mustGenerateRandomString(16)),
			"a reset link from before the password change must not reset the new password")
	})

	s.Run("email change", func() {
		user := s.mustCredentialUser()
		link := s.mustInsertResetToken(user)
		status, _ := s.postAccountForm(s.mustSignInAs(user), "/oauth/change-email", url.Values{
			"new_email": {s.mustGenerateAlphanumericString(12) + "@example.com"},
			"password":  {user.Password},
		})
		s.Require().Equal(http.StatusOK, status, "email change should succeed")

		s.Zero(s.resetTokenCount(user))
		s.Equal(http.StatusBadRequest, s.resetPassword(link, "Attacker-"+s.mustGenerateRandomString(16)),
			"a reset link mailed to the old address must not work after the email change")
	})

	s.Run("another reset", func() {
		user := s.mustCredentialUser()
		first := s.mustInsertResetToken(user)
		second := s.mustInsertResetToken(user)
		s.Require().Equal(http.StatusFound, s.resetPassword(first, "Reset-"+s.mustGenerateRandomString(16)),
			"the first link should reset the password")

		s.Zero(s.resetTokenCount(user))
		s.Equal(http.StatusBadRequest, s.resetPassword(second, "Attacker-"+s.mustGenerateRandomString(16)),
			"a second outstanding link must not reset the password again")
	})
}

// TestCodeDiesOnPasswordChange is the scenario end to end: someone holding the
// victim's session mints a code with their own PKCE verifier through the real
// authorize and consent flow; the victim changes their password; the code is
// then worthless. Before, it redeemed for a fresh 30-day refresh family.
func (s *OAuthFlowSuite) TestCodeDiesOnPasswordChange() {
	client, _ := s.mustRefreshClientAndUser(false)
	user := s.mustCredentialUser()
	scv := s.mustCreateStateAndCodeVerifier()
	code := s.mustLoginAndConsent(user, client.ClientID, client.RedirectUris[0], "openid", scv)

	s.changePassword(s.mustSignInAs(user), user)

	status, oauthErr := s.exchangeCode(client, code, scv)
	s.Equal(http.StatusBadRequest, status)
	s.Equal("invalid_grant", oauthErr, "a code issued before the password change must not be exchanged after it")
}

// TestCodeDiesOnCredentialChange covers the other changes that end codes in
// flight. For each, the user's code row is gone, and presenting it is refused
// as invalid_grant. A code of another user's, issued at the same moment, must
// still redeem: it shows the exchange works, and that the cleanup is the
// user's own.
func (s *OAuthFlowSuite) TestCodeDiesOnCredentialChange() {
	cases := []struct {
		name   string
		change func(user UserWithPassword)
	}{
		{"password reset", func(user UserWithPassword) {
			link := s.mustInsertResetToken(user)
			s.Require().Equal(http.StatusFound, s.resetPassword(link, "Reset-"+s.mustGenerateRandomString(16)))
		}},
		// For the two closures the code exchange also refuses an inactive user's
		// code, so the exchange alone would pass without the cleanup; what these
		// two show is that the row is deleted, and that a dead code is refused
		// cleanly as invalid_grant, not as the server_error an inactive user's
		// code used to produce.
		{"deactivation", func(user UserWithPassword) {
			status, _ := s.postAccountForm(s.mustSignInAs(user), "/oauth/deactivate-account", url.Values{"password": {user.Password}})
			s.Require().Equal(http.StatusFound, status, "deactivation should succeed")
		}},
		{"account deletion", func(user UserWithPassword) {
			status, _ := s.postAccountForm(s.mustSignInAs(user), "/oauth/delete-account", url.Values{"password": {user.Password}})
			s.Require().Equal(http.StatusOK, status, "deletion should succeed")
		}},
		{"MFA disabled", func(user UserWithPassword) {
			browser := s.mustSignInAs(user)
			secret := s.mustGenerateTOTPSecret(user)
			s.mustEnableMFAForUser(user, secret)
			code, err := generateTOTPCode(secret)
			s.Require().NoError(err)
			status, _ := s.postAccountForm(browser, "/oauth/mfa-disable", url.Values{"password": {user.Password}, "code": {code}})
			s.Require().Equal(http.StatusFound, status, "MFA disable should succeed")
		}},
	}
	for _, c := range cases {
		s.Run(c.name, func() {
			client := s.mustTrustedCodeClient()
			user := s.mustCredentialUser()
			bystander := s.mustCredentialUser()
			code, scv := s.mustInsertCode(client, user)
			otherCode, otherSCV := s.mustInsertCode(client, bystander)

			c.change(user)

			s.False(s.codeExists(code), "the user's unexchanged code must be deleted")
			status, oauthErr := s.exchangeCode(client, code, scv)
			s.Equal(http.StatusBadRequest, status)
			s.Equal("invalid_grant", oauthErr, "the user's code must not survive the change")
			status, oauthErr = s.exchangeCode(client, otherCode, otherSCV)
			s.Equal(http.StatusOK, status, "another user's code is untouched (error %q)", oauthErr)
		})
	}
}

// mustGenerateTOTPSecret makes a TOTP secret for user.
func (s *OAuthFlowSuite) mustGenerateTOTPSecret(user UserWithPassword) string {
	s.T().Helper()
	key, err := mfa.GenerateSecret(user.Username)
	s.Require().NoError(err)
	return mfa.GetSecret(key)
}

// TestDeactivationEndsEverySession: before, deactivation deleted only the
// session that asked for it, and one on another device lived on.
func (s *OAuthFlowSuite) TestDeactivationEndsEverySession() {
	user := s.mustCredentialUser()
	here := s.mustSignInAs(user)
	elsewhere := s.mustSignInAs(user)
	s.Require().True(s.signedIn(elsewhere))

	status, _ := s.postAccountForm(here, "/oauth/deactivate-account", url.Values{"password": {user.Password}})
	s.Require().Equal(http.StatusFound, status, "deactivation should succeed")

	s.False(s.signedIn(elsewhere), "deactivation must end the session on the other device")
	s.False(s.signedIn(here), "and its own")
}

// mustStartMFASetup opens the setup page on browser, which stores a pending
// secret, and returns that secret.
func (s *OAuthFlowSuite) mustStartMFASetup(browser *http.Client, user UserWithPassword) string {
	s.T().Helper()
	resp, err := browser.Get(testBaseURL + "/oauth/mfa-setup")
	s.Require().NoError(err)
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	s.Require().Equal(http.StatusOK, resp.StatusCode)
	pending, err := s.datastore.Q.GetMFAEnrollmentPending(s.T().Context(), user.ID)
	s.Require().NoError(err)
	return pending.Secret
}

func (s *OAuthFlowSuite) mfaEnabled(user UserWithPassword) bool {
	s.T().Helper()
	status, err := s.datastore.Q.GetUserMFAStatus(s.T().Context(), user.ID)
	s.Require().NoError(err)
	return status.MfaEnabled
}

// TestMFAEnableRequiresPassword: a session alone must not be enough to enroll
// an authenticator, or a stolen one could lock the owner out of their account.
func (s *OAuthFlowSuite) TestMFAEnableRequiresPassword() {
	user := s.mustCredentialUser()
	browser := s.mustSignInAs(user)
	secret := s.mustStartMFASetup(browser, user)
	code, err := generateTOTPCode(secret)
	s.Require().NoError(err)

	status, body := s.postAccountForm(browser, "/oauth/mfa-setup", url.Values{"code": {code}})
	s.Equal(http.StatusOK, status)
	s.Contains(body, "Password is required to enable MFA")
	s.Contains(body, secret, "the page keeps the same pending secret")
	s.False(s.mfaEnabled(user), "no password: MFA must stay off")

	status, body = s.postAccountForm(browser, "/oauth/mfa-setup", url.Values{"code": {code}, "password": {"wrong-" + user.Password}})
	s.Equal(http.StatusUnauthorized, status)
	s.Contains(body, "Password is incorrect")
	s.False(s.mfaEnabled(user), "wrong password: MFA must stay off")
}

// TestMFAEnableEndsOtherCredentials: enabling MFA with the right password
// ends every other session, every token and every code in flight, and keeps
// the session that did it.
func (s *OAuthFlowSuite) TestMFAEnableEndsOtherCredentials() {
	client := s.mustTrustedCodeClient()
	user := s.mustCredentialUser()
	refreshToken := s.mustInsertRefreshToken(client, user.ID, mustNewFamily(s), time.Now().Add(24*time.Hour))
	code, scv := s.mustInsertCode(client, user)

	here := s.mustSignInAs(user)
	elsewhere := s.mustSignInAs(user)
	secret := s.mustStartMFASetup(here, user)
	totpCode, err := generateTOTPCode(secret)
	s.Require().NoError(err)

	resp, err := csrfPostFormLogin(s.T(), here, testBaseURL+"/oauth/mfa-setup", url.Values{
		"code": {totpCode}, "password": {user.Password},
	})
	s.Require().NoError(err)
	resp.Body.Close()
	s.Require().Equal(http.StatusFound, resp.StatusCode)
	s.Require().Equal("/oauth/account-settings?mfa_enabled=true", resp.Header.Get("Location"))
	s.Require().True(s.mfaEnabled(user))

	s.True(s.signedIn(here), "the session that enabled MFA is kept")
	s.False(s.signedIn(elsewhere), "every other session must sign in again, now with the second factor")
	s.requireRevokedFor(refreshToken, revokedLogout, "enabling MFA revokes the user's tokens")
	status, oauthErr := s.exchangeCode(client, code, scv)
	s.Equal(http.StatusBadRequest, status)
	s.Equal("invalid_grant", oauthErr, "a code issued before MFA was enabled must not be exchanged after it")
}

// codeExists reports whether an authorization code row is still stored. It
// matches the code raw or as its SHA-256 hex, so it stays meaningful (rather
// than vacuously false) once codes are stored hashed.
func (s *OAuthFlowSuite) codeExists(code string) bool {
	s.T().Helper()
	var n int
	s.Require().NoError(s.datastore.DB.QueryRowContext(s.T().Context(),
		`SELECT count(*) FROM oauth_authorization_codes
		 WHERE code IN ($1, encode(sha256(convert_to($1, 'UTF8')), 'hex'))`, code).Scan(&n))
	return n > 0
}

// TestMFAChallengeDiesOnPasswordReset: signing in to an MFA account with the
// password opens a challenge (auth_mfa_pending) that one TOTP code turns into
// a session. Before, a challenge opened with the old password survived a
// reset, so whoever held the old password and a code could finish signing in
// after the owner had reset it.
func (s *OAuthFlowSuite) TestMFAChallengeDiesOnPasswordReset() {
	user, totpSecret, client := s.mustCreateMFAUser()
	csrfToken, csrfCookie := fetchCSRFToken(s.T(), s.httpClient, testBaseURL+"/oauth/login")
	pendingID := s.mustReachMFAStep(user, client, csrfToken, csrfCookie)

	link := s.mustInsertResetToken(user)
	s.Require().Equal(http.StatusFound, s.resetPassword(link, "Reset-"+s.mustGenerateRandomString(16)))

	var open int
	s.Require().NoError(s.datastore.DB.QueryRowContext(s.T().Context(),
		`SELECT count(*) FROM auth_mfa_pending WHERE user_id = $1`, user.ID).Scan(&open))
	s.Zero(open, "the reset must delete the user's open MFA challenges")

	code, err := generateTOTPCode(totpSecret)
	s.Require().NoError(err)
	browser := s.newBrowser()
	resp := s.postFormOn(browser, testBaseURL+"/oauth/mfa", csrfToken, csrfCookie, url.Values{
		"pending_id": {pendingID},
		"code":       {code},
	})
	resp.Body.Close()
	for _, c := range resp.Cookies() {
		s.False(c.Name == "session_id" && c.Value != "", "completing a pre-reset MFA challenge must not set a session")
	}
	s.False(s.signedIn(browser), "a challenge opened with the old password must not become a session")
}

// failSessionDeletesFor makes every delete of user's sessions fail, until the
// returned func is called, so a test can see a cleanup failure's effect.
func (s *OAuthFlowSuite) failSessionDeletesFor(user UserWithPassword) func() {
	s.T().Helper()
	ctx := s.T().Context()
	_, err := s.datastore.DB.ExecContext(ctx, fmt.Sprintf(`
CREATE FUNCTION test_fail_session_delete() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
	IF OLD.user_id = '%s' THEN
		RAISE EXCEPTION 'injected session delete failure';
	END IF;
	RETURN OLD;
END $$`, user.ID))
	s.Require().NoError(err)
	_, err = s.datastore.DB.ExecContext(ctx, `CREATE TRIGGER test_fail_session_delete
BEFORE DELETE ON auth_sessions FOR EACH ROW EXECUTE FUNCTION test_fail_session_delete()`)
	s.Require().NoError(err)
	return func() {
		_, err := s.datastore.DB.ExecContext(ctx, `DROP TRIGGER test_fail_session_delete ON auth_sessions`)
		s.Require().NoError(err)
		_, err = s.datastore.DB.ExecContext(ctx, `DROP FUNCTION test_fail_session_delete()`)
		s.Require().NoError(err)
	}
}

// TestCredentialChangeIsAllOrNothing: a change and its cleanup commit
// together. Before, a failed cleanup was only logged, and the user was told
// they had been signed out everywhere when they had not.
func (s *OAuthFlowSuite) TestCredentialChangeIsAllOrNothing() {
	s.Run("password change", func() {
		user := s.mustCredentialUser()
		link := s.mustInsertResetToken(user)
		browser := s.mustSignInAs(user)
		restore := s.failSessionDeletesFor(user)
		newPassword := "Changed-" + s.mustGenerateRandomString(16)
		status, _ := s.postAccountForm(browser, "/oauth/change-password", url.Values{
			"current_password": {user.Password},
			"new_password":     {newPassword},
			"confirm_password": {newPassword},
		})
		restore()

		s.Equal(http.StatusInternalServerError, status, "a failed cleanup fails the change")
		stored, err := s.datastore.Q.GetUserByID(s.T().Context(), user.ID)
		s.Require().NoError(err)
		s.Equal(user.PasswordHash, stored.PasswordHash, "the password must be unchanged")
		s.Equal(1, s.resetTokenCount(user), "nothing else was cleaned up either")
		s.True(s.signedIn(browser))
		s.Equal(http.StatusFound, s.resetPassword(link, "Reset-"+s.mustGenerateRandomString(16)),
			"the reset link still works, since the password never changed")
	})

	s.Run("MFA enable", func() {
		user := s.mustCredentialUser()
		browser := s.mustSignInAs(user)
		elsewhere := s.mustSignInAs(user) // a session for the cleanup to (fail to) delete
		secret := s.mustStartMFASetup(browser, user)
		totpCode, err := generateTOTPCode(secret)
		s.Require().NoError(err)
		restore := s.failSessionDeletesFor(user)
		status, _ := s.postAccountForm(browser, "/oauth/mfa-setup", url.Values{
			"code": {totpCode}, "password": {user.Password},
		})
		restore()

		s.Equal(http.StatusInternalServerError, status, "a failed cleanup fails the enrollment")
		s.False(s.mfaEnabled(user), "MFA must not be on with the old sessions still alive")
		s.True(s.signedIn(elsewhere))
	})
}

// TestCodeOlderThanPasswordIsRefused: a code issued before the password last
// changed is refused at the exchange even if it escaped the delete (a request
// racing the change's transaction). Simulated by changing password_changed_at
// with no cleanup at all.
func (s *OAuthFlowSuite) TestCodeOlderThanPasswordIsRefused() {
	client := s.mustTrustedCodeClient()
	user := s.mustCredentialUser()
	before, beforeSCV := s.mustInsertCode(client, user)
	_, err := s.datastore.DB.ExecContext(s.T().Context(),
		`UPDATE auth_users SET password_changed_at = now() WHERE id = $1`, user.ID)
	s.Require().NoError(err)
	after, afterSCV := s.mustInsertCode(client, user)

	status, oauthErr := s.exchangeCode(client, before, beforeSCV)
	s.Equal(http.StatusBadRequest, status)
	s.Equal("invalid_grant", oauthErr, "a code older than the password must be refused")
	status, oauthErr = s.exchangeCode(client, after, afterSCV)
	s.Equal(http.StatusOK, status, "a code issued after the change redeems (error %q)", oauthErr)
}
