package httpserver

import (
	"log"
	"net/http"
	"net/url"
	"time"

	"github.com/go-chi/chi/v5/middleware"
)

// loggableQueryParams lists the query parameters whose values may be written to the
// access log. Every other parameter is logged by name with its value replaced by
// "REDACTED".
//
// It is an allow-list rather than a deny-list because the secrets that reach a query
// string are open-ended: password-reset and email-verification links carry
// single-use tokens in "token"; /oauth/mfa carries the pending-login id in
// "pending"; and every handler reads its form with r.FormValue, which accepts a
// query string as readily as a POST body -- so a client that puts client_secret,
// code_verifier, refresh_token, password, new_password, or any field a future form
// adds, into the URL would otherwise have it logged. A deny-list has to anticipate
// every such name; this one fails closed. Add a key here only if its value is
// never secret and never personal (login_hint, for one, is an email address).
var loggableQueryParams = map[string]bool{
	// OAuth/OIDC request and response parameters that are public by design.
	"client_id":                true,
	"redirect_uri":             true,
	"post_logout_redirect_uri": true,
	"response_type":            true,
	"response_mode":            true,
	"grant_type":               true,
	"scope":                    true,
	"state":                    true,
	"prompt":                   true,
	"resource":                 true,
	"code_challenge_method":    true,
	"error":                    true,
	"error_description":        true,
	"iss":                      true,
	"return_to":                true,
	// The account pages' status flags and the admin API's paging.
	"success":          true,
	"registered":       true,
	"deactivated":      true,
	"reactivated":      true,
	"password_changed": true,
	"password_reset":   true,
	"email_verified":   true,
	"mfa_enabled":      true,
	"mfa_disabled":     true,
	"account_deleted":  true,
	"limit":            true,
	"offset":           true,
}

// requestLoggingMiddleware is a thin replacement for chi's middleware.Logger. chi's
// default logger logs the full request URI -- including the raw query string --
// verbatim, which would write single-use secret tokens straight into access logs (and
// from there into any log aggregation/shipping downstream). This middleware logs the
// same operationally useful fields (request ID, method, path, status, response size,
// duration) but redacts sensitive query parameter values first.
//
// It does not change the token-in-URL design itself (that would be a bigger change);
// it only keeps the token out of logs.
func requestLoggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		ww := middleware.NewWrapResponseWriter(w, r.ProtoMajor)

		defer func() {
			reqID := middleware.GetReqID(r.Context())
			log.Printf("[%s] %s %s -> %d %dB in %s",
				reqID, r.Method, redactedRequestPath(r.URL), ww.Status(), ww.BytesWritten(), time.Since(start))
		}()

		next.ServeHTTP(ww, r)
	})
}

// debugf logs a [DEBUG]-prefixed message when config.Debug is enabled (DEBUG=true), and
// is a no-op otherwise. Handlers use it for verbose flow/user-ID logging that is useful
// while debugging auth flows locally but too noisy to leave on unconditionally in
// production. Callers should not include the "[DEBUG] " prefix or a trailing newline in
// format; debugf adds the prefix itself (log.Printf already appends the newline).
func (s *Server) debugf(format string, args ...any) {
	if !s.config.Debug {
		return
	}
	log.Printf("[DEBUG] "+format, args...)
}

// redactedRequestPath returns the request path and query string for the access log.
//
// The path is the escaped form (u.EscapedPath), never the decoded u.Path: a decoded
// %0A would end the log line, letting a request forge the next one.
//
// Every query parameter not in loggableQueryParams is logged as REDACTED=REDACTED,
// its name included: a bare key can itself be a secret (a password pasted as
// "?hunter2"). A query with only loggable parameters is returned unmodified;
// otherwise it is re-serialized via url.Values.Encode, which reorders and re-escapes
// parameters. A query string that does not parse (Go skips such pairs, so a secret in
// one would otherwise pass through unseen) is redacted whole.
func redactedRequestPath(u *url.URL) string {
	path := u.EscapedPath()
	if u.RawQuery == "" {
		return path
	}

	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return path + "?REDACTED"
	}
	out := url.Values{}
	redacted := false
	for key, values := range q {
		if loggableQueryParams[key] {
			out[key] = values
			continue
		}
		for range values {
			out.Add("REDACTED", "REDACTED")
		}
		redacted = true
	}
	if !redacted {
		return path + "?" + u.RawQuery
	}
	return path + "?" + out.Encode()
}
