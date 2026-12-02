package httpserver

import (
	"context"
	"log"

	"github.com/eswan18/identity/pkg/db"
	"github.com/google/uuid"
)

// credentialCleanup says which of a user's outstanding credentials
// endCredentials ends. Each credential change or account closure picks the
// ones it invalidates; see the callers.
type credentialCleanup struct {
	// sessions deletes the user's browser sessions: every one, or every one
	// but keepSessionID when that is set (the request's own, for a change that
	// should not sign the person making it out).
	sessions      bool
	keepSessionID string
	// codes deletes the user's authorization codes not yet exchanged. Without
	// this a code minted before the change -- by anyone holding a session then,
	// with their own PKCE verifier -- could be redeemed after it, for a fresh
	// refresh-token family the token revocation below never saw.
	codes bool
	// tokens revokes every live access and refresh token the user holds.
	tokens bool
	// resetTokens deletes every password-reset link the user has been mailed,
	// used or not.
	resetTokens bool
}

// signOutEverywhere is what a password change or reset and an account closure
// end: every session (the caller's own included), every code in flight, every
// token, and every reset link.
var signOutEverywhere = credentialCleanup{sessions: true, codes: true, tokens: true, resetTokens: true}

// endCredentials ends the user's credentials that c names. Callers run it
// after the change that warrants it has been written, so each step is
// best-effort: a failure is logged and the rest still run, because by then the
// change cannot be undone and the more of the cleanup that happens the better.
//
// Sessions go first, so no surviving session can mint a new code after the
// codes are deleted; codes go before tokens, so a code exchanged in between
// has its tokens caught by the revocation.
func (s *Server) endCredentials(ctx context.Context, caller string, userID uuid.UUID, c credentialCleanup) {
	if c.sessions {
		var err error
		if c.keepSessionID != "" {
			err = s.datastore.Q.DeleteOtherUserSessions(ctx, db.DeleteOtherUserSessionsParams{
				UserID: userID, KeepSessionID: c.keepSessionID,
			})
		} else {
			err = s.datastore.Q.DeleteAllUserSessions(ctx, userID)
		}
		if err != nil {
			log.Printf("[ERROR] %s: Failed to delete sessions: %v", caller, err)
		}
	}
	if c.codes {
		if _, err := s.datastore.Q.DeleteUnconsumedUserAuthorizationCodes(ctx, userID); err != nil {
			log.Printf("[ERROR] %s: Failed to delete authorization codes: %v", caller, err)
		}
	}
	if c.tokens {
		if err := s.datastore.Q.RevokeAllUserTokens(ctx, db.RevokeAllUserTokensParams{
			UserID: uuid.NullUUID{UUID: userID, Valid: true}, Reason: string(revokedLogout),
		}); err != nil {
			log.Printf("[ERROR] %s: Failed to revoke tokens: %v", caller, err)
		}
	}
	if c.resetTokens {
		if err := s.datastore.Q.DeleteUserPasswordResetTokens(ctx, userID); err != nil {
			log.Printf("[ERROR] %s: Failed to delete password reset tokens: %v", caller, err)
		}
	}
}
