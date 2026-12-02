//go:build integration

package httpserver

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"

	"github.com/eswan18/identity/pkg/db"
)

// hexSHA256 is what bearer_hash (migration 000018) stores for a value.
func hexSHA256(v string) string {
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:])
}

// TestBearerSecretsStoredHashed: after a sign-in and a full code exchange the
// database holds the SHA-256 of the session ID and the refresh token, never
// the values themselves, and no session, code or refresh token row anywhere
// holds anything but a hash. A copy of the database (staging, a preview
// branch) therefore cannot be used to act as anyone.
func (s *OAuthFlowSuite) TestBearerSecretsStoredHashed() {
	httpClient, _ := s.mustLoginAndGetAuthorizeClient(db.CreateOAuthClientParams{
		ClientID:        s.mustGenerateRandomString(8),
		Name:            s.mustGenerateRandomString(8),
		RedirectUris:    []string{"http://localhost:8080/callback"},
		AllowedScopes:   []string{"openid"},
		DefaultResource: testResource("http://localhost:8080"),
	})
	base, err := url.Parse("http://localhost:8080/oauth/login")
	s.Require().NoError(err)
	var sessionID string
	for _, c := range httpClient.Jar.Cookies(base) {
		if c.Name == "session_id" || c.Name == "__Host-session_id" {
			sessionID = c.Value
		}
	}
	s.Require().NotEmpty(sessionID, "login must set a session cookie")
	s.assertRowCount("auth_sessions", "id = $1", sessionID, 0)
	s.assertRowCount("auth_sessions", "id = $1", hexSHA256(sessionID), 1)

	flow := s.mustCompleteOAuthFlow(db.CreateOAuthClientParams{
		ClientID:        s.mustGenerateRandomString(8),
		Name:            s.mustGenerateRandomString(8),
		RedirectUris:    []string{"http://localhost:8080/callback"},
		AllowedScopes:   []string{"openid", "profile", "email"},
		DefaultResource: testResource("http://localhost:8080"),
	})
	rt := flow.TokenResponse.RefreshToken
	s.Require().NotEmpty(rt)
	s.assertRowCount("oauth_tokens", "refresh_token = $1", rt, 0)
	s.assertRowCount("oauth_tokens", "refresh_token = $1", hexSHA256(rt), 1)

	// The flow's code was stored too; it and every other row must be a hash.
	const notAHash = `!~ $1`
	hashPattern := "^[0-9a-f]{64}$"
	s.assertRowCount("auth_sessions", "id "+notAHash, hashPattern, 0)
	s.assertRowCount("oauth_authorization_codes", "code "+notAHash, hashPattern, 0)
	s.assertRowCount("oauth_tokens", "refresh_token IS NOT NULL AND refresh_token "+notAHash, hashPattern, 0)
	s.assertRowCount("auth_mfa_pending", "id "+notAHash, hashPattern, 0)

	// And the raw refresh token still works, through the hash.
	refreshed := s.mustRefresh(flow.Client, rt)
	s.Require().NotEmpty(refreshed.RefreshToken)
}
