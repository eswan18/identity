//go:build integration

package httpserver

import (
	"net/http"
	"net/url"
)

// loginAttempts posts the sign-in form for username once per password, from
// one browser and one CSRF token (so the per-IP limiter, 20/min, isn't what
// stops it), and returns each status.
func (s *OAuthFlowSuite) loginAttempts(username string, passwords ...string) []int {
	s.T().Helper()
	browser := s.newBrowser()
	csrfToken, _ := fetchCSRFToken(s.T(), browser, testBaseURL+"/oauth/login")
	var statuses []int
	for _, pw := range passwords {
		resp := s.postForm(browser, testBaseURL+"/oauth/login", url.Values{
			"username": {username}, "password": {pw}, "csrf_token": {csrfToken},
		})
		resp.Body.Close()
		statuses = append(statuses, resp.StatusCode)
	}
	return statuses
}

func repeat(s string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = s
	}
	return out
}

// TestPasswordBudget_PerAccount: once a username's burst of attempts is
// spent, even the right password is refused (429) until it refills; nothing
// about the IP changes that.
func (s *OAuthFlowSuite) TestPasswordBudget_PerAccount() {
	s.server.ResetRateLimits()
	user := s.newTestUser()

	got := s.loginAttempts(user.Username, append(repeat("wrong-password", passwordAttemptBurst), user.Password)...)
	for i := range passwordAttemptBurst {
		s.Equal(http.StatusUnauthorized, got[i], "attempt %d is within the budget", i+1)
	}
	s.Equal(http.StatusTooManyRequests, got[passwordAttemptBurst], "the budget is spent, so even the right password waits")

	// Another account is unaffected.
	other := s.newTestUser()
	s.Equal([]int{http.StatusFound}, s.loginAttempts(other.Username, other.Password))
}

// TestPasswordBudget_SameForUnknownUsernames: a name with no account runs
// out exactly like a real one, so the 429 reveals nothing.
func (s *OAuthFlowSuite) TestPasswordBudget_SameForUnknownUsernames() {
	s.server.ResetRateLimits()
	got := s.loginAttempts("nobody-"+s.mustGenerateAlphanumericString(8), repeat("whatever-password", passwordAttemptBurst+1)...)
	s.Equal(http.StatusUnauthorized, got[passwordAttemptBurst-1])
	s.Equal(http.StatusTooManyRequests, got[passwordAttemptBurst])
}

// TestPasswordBudget_SuccessRefills: a successful sign-in restores the whole
// budget, so a user who mistypes now and then never accumulates toward it.
func (s *OAuthFlowSuite) TestPasswordBudget_SuccessRefills() {
	s.server.ResetRateLimits()
	user := s.newTestUser()
	attempts := append(repeat("wrong-password", passwordAttemptBurst-1), user.Password)
	attempts = append(attempts, repeat("wrong-password", passwordAttemptBurst-1)...)
	for i, status := range s.loginAttempts(user.Username, attempts...) {
		s.NotEqual(http.StatusTooManyRequests, status, "attempt %d", i+1)
	}
}
