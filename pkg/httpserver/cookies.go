package httpserver

import "net/http"

// Base names of the browser cookies. Over HTTPS each is sent with the __Host-
// prefix; see cookieName.
const (
	sessionCookieBase = "session_id"
	csrfCookieBase    = "csrf_token"
)

// hostCookiePrefix makes the browser refuse the cookie unless it is Secure, has
// Path=/ and has no Domain attribute. A cookie set by a sibling host (anything
// under the same registrable domain, e.g. another *.ethanswan.com service) must
// carry a Domain to reach this host, so it can never be a __Host- cookie: the
// prefix closes off cookie tossing, where a sibling plants a same-named cookie
// that the browser then sends ahead of ours.
const hostCookiePrefix = "__Host-"

// cookieName returns the name a cookie is set and read under. Browsers reject a
// __Host- cookie that is not Secure, and Secure cookies are not set over plain
// http, so the prefix is used only when the service is reached over HTTPS; local
// http development keeps the plain name.
func cookieName(base string, secure bool) string {
	if secure {
		return hostCookiePrefix + base
	}
	return base
}

// sessionCookieName is the name of the authenticated session cookie.
func (s *Server) sessionCookieName() string {
	return cookieName(sessionCookieBase, s.isSecureContext())
}

// csrfCookieName is the name of the double-submit CSRF cookie.
func (s *Server) csrfCookieName() string {
	return cookieName(csrfCookieBase, s.isSecureContext())
}

// clearSessionCookie expires the session cookie in the browser. Its attributes
// match setSessionCookie's, which a __Host- cookie requires.
func (s *Server) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     s.sessionCookieName(),
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   s.isSecureContext(),
		SameSite: http.SameSiteLaxMode,
	})
}
