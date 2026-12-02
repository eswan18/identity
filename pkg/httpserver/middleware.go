package httpserver

import (
	"context"
	"net/http"
	"time"

	"github.com/eswan18/identity/pkg/avatar"
	"github.com/eswan18/identity/pkg/db"
	"github.com/eswan18/identity/pkg/membudget"
)

// userCtxKey is the unexported context key under which the authenticated user is
// stored by the requireUser middlewares. Using a distinct unexported type avoids
// collisions with any other context value.
type userCtxKey struct{}

// userFromContext returns the authenticated user previously stored in ctx by one
// of the requireUser middlewares. ok is false when no user is present (which,
// behind the middleware, should not happen).
func userFromContext(ctx context.Context) (db.AuthUser, bool) {
	user, ok := ctx.Value(userCtxKey{}).(db.AuthUser)
	return user, ok
}

// contextWithUser returns a copy of ctx carrying the given authenticated user.
func contextWithUser(ctx context.Context, user db.AuthUser) context.Context {
	return context.WithValue(ctx, userCtxKey{}, user)
}

// requireActiveUser is middleware that loads the active (non-deactivated) user
// from the session cookie. With no signed-in user it redirects (302 Found) to
// /oauth/login, carrying the page asked for so sign-in returns there
// (loginURLReturningTo); on success it stores the user in the request context
// (retrievable via userFromContext) and calls next.
//
// A signed-in user whose account is deactivated is sent to account settings
// (where they can reactivate it) rather than to login: they are already signed
// in, and login would only send them back here. That matters most right after
// sign-in, when the page carried as return_to is one of these.
func (s *Server) requireActiveUser(next http.Handler) http.Handler {
	return s.requireUserWith(requireActive(next), s.getUserFromSessionIncludingInactive)
}

// requireActive runs after requireUserWith has put the user in the context,
// and lets only an active one through to next.
func requireActive(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if user, ok := userFromContext(r.Context()); !ok || !user.IsActive {
			http.Redirect(w, r, defaultAfterSignIn, http.StatusFound)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// requireUser is middleware identical to requireActiveUser except it also accepts
// deactivated users (via getUserFromSessionIncludingInactive). It is used for the
// account-settings, deactivate-account, and reactivate-account routes, which must
// remain reachable for a user whose account is inactive.
func (s *Server) requireUser(next http.Handler) http.Handler {
	return s.requireUserWith(next, s.getUserFromSessionIncludingInactive)
}

// requireUserWith is the shared implementation for the requireUser middlewares.
// The lookup function selects which session helper (active-only vs including
// inactive) is used to resolve the user.
func (s *Server) requireUserWith(next http.Handler, lookup func(*http.Request) (db.AuthUser, error)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, err := lookup(r)
		if err != nil {
			http.Redirect(w, r, loginURLReturningTo(r), http.StatusFound)
			return
		}
		next.ServeHTTP(w, r.WithContext(contextWithUser(r.Context(), user)))
	})
}

// maxAvatarUploadBytes bounds the raw HTTP request body of a change-avatar
// upload to avatar.MaxAvatarRequestBodySize BEFORE any form parsing occurs, and
// eagerly parses the multipart form so that bound is actually enforced at this
// point in the middleware chain rather than later.
//
// Why this has to run here, ahead of csrfMiddleware:
//
// POST /oauth/change-avatar sits behind csrfMiddleware (see routes.go), which
// calls r.FormValue(csrfFormField) to read the csrf_token field. Because this
// route's content type is multipart/form-data, that FormValue call triggers
// r.ParseMultipartForm(32<<20) internally (Go's default). The "maxMemory"
// argument to ParseMultipartForm is NOT an overall body-size limit - it only
// controls how much of the body is buffered in memory before the rest is
// spooled to a temporary file on disk. Without a cap on r.Body itself, a
// client can POST a multi-gigabyte body to this route and csrfMiddleware's
// implicit parse (or, previously, the handler's own ParseMultipartForm call)
// will read and spool the entire thing to disk before any size check - the
// handler's 5MB avatar.MaxAvatarSize check included - ever runs. That is the
// DoS this middleware closes.
//
// Wrapping r.Body in http.MaxBytesReader and forcing the parse here, ahead of
// csrfMiddleware in the chain (see the r.With(...) registration in
// routes.go), makes the limit bind on the very first parse of the body,
// whoever triggers it. If the body is within bounds, ParseMultipartForm
// succeeds and caches the result on the request (r.MultipartForm), so both
// csrfMiddleware's later FormValue call and the handler's own
// ParseMultipartForm call are cheap no-ops against the already-parsed form -
// including the csrf_token field, which parses normally since the bound
// leaves it comfortably room (see avatar.MaxAvatarRequestBodySize). If the
// body exceeds the limit, ParseMultipartForm returns an error and we respond
// immediately with 413, before the CSRF check or the handler ever run.
//
// It runs after requireActiveUser (see routes.go), so an anonymous request is
// turned away before its body is read at all, and it holds a slot of
// avatarUploads for the whole upload: a signed-in user can still make the
// server hold up to MaxAvatarRequestBodySize of form values plus the file it
// reads, and slow uploads can hold that for the read timeout, so only a few
// may do so at once. File parts beyond avatarUploadMemory spool to disk.
func (s *Server) maxAvatarUploadBytes(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		release, err := avatarUploads.Acquire(avatarUploadCost)
		if err != nil {
			s.renderError(w, http.StatusServiceUnavailable, "Server Busy",
				"Too many uploads are in progress. Please try again in a moment.", "")
			return
		}
		defer release()
		r.Body = http.MaxBytesReader(w, r.Body, avatar.MaxAvatarRequestBodySize)
		if err := r.ParseMultipartForm(avatarUploadMemory); err != nil {
			s.renderError(w, http.StatusRequestEntityTooLarge, "File Too Large",
				"The file you uploaded is too large. Maximum upload size is 5MB.", "")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// avatarUploadMemory is how much of an upload's file parts ParseMultipartForm
// keeps in memory; the rest goes to a temporary file, which net/http removes
// when the request ends.
const avatarUploadMemory = 1 << 20

// avatarUploadCost is what one in-flight upload may hold in memory: up to the
// whole capped body as non-file form values (ParseMultipartForm keeps those in
// memory regardless of avatarUploadMemory), plus the file read into memory
// for resizing, plus the spooled part's in-memory share.
const avatarUploadCost = avatar.MaxAvatarRequestBodySize + avatar.MaxAvatarSize + avatarUploadMemory

// avatarUploads admits two uploads at a time. It is separate from
// membudget.Default so that slow uploads cannot starve sign-ins; the image
// decode that follows still draws on membudget.Default. Its total is part of
// the sizing in membudget.Total's comment.
var avatarUploads = membudget.New(2*avatarUploadCost, 10*time.Second)

// maxRequestBodyBytes caps every request body except the avatar upload's.
// Every other body this server accepts is a short form or a small JSON
// document; the largest (admin user creation) is well under 1KiB.
const maxRequestBodyBytes = 64 << 10

// avatarUploadPath is the one route whose body may exceed
// maxRequestBodyBytes; maxAvatarUploadBytes bounds it instead.
const avatarUploadPath = "/oauth/change-avatar"

// limitRequestBody bounds request bodies before anything parses them.
//
// Without it, the first r.FormValue on a multipart/form-data request --
// csrfMiddleware's, or the token, introspection, revocation and userinfo
// handlers' -- runs ParseMultipartForm with Go's default 32MB memory limit
// plus 10MB of non-file values, holding tens of megabytes per request.
// A script can supply its own CSRF cookie and field, so that much is
// reachable with no account, and a handful of concurrent requests exceeded
// the pod's memory limit.
//
// A body that declares itself too large is refused with 413 up front; one
// that does not (chunked) is wrapped in http.MaxBytesReader, so a parse stops
// at the cap and the request then fails its CSRF or parameter checks.
func limitRequestBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == avatarUploadPath {
			next.ServeHTTP(w, r)
			return
		}
		if r.ContentLength > maxRequestBodyBytes {
			http.Error(w, "Request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
		next.ServeHTTP(w, r)
	})
}
