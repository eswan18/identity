package httpserver

import (
	"context"
	"fmt"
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
	// should not sign the person making it out). It also deletes the user's
	// open MFA login challenges (auth_mfa_pending): each is a password check
	// already passed, one TOTP code away from becoming a session.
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
// end: every session and MFA login challenge (the caller's own session
// included), every code in flight, every token, and every reset link.
var signOutEverywhere = credentialCleanup{sessions: true, codes: true, tokens: true, resetTokens: true}

type cleanupStep struct {
	name string
	run  func(ctx context.Context, q *db.Queries) error
}

// steps lists c's cleanup for userID, in order. Sessions (and MFA challenges)
// go first, so no surviving session can mint a new code after the codes are
// deleted; codes go before tokens, so a code exchanged in between has its
// tokens caught by the revocation.
func (c credentialCleanup) steps(userID uuid.UUID) []cleanupStep {
	var steps []cleanupStep
	if c.sessions {
		steps = append(steps, cleanupStep{"delete sessions", func(ctx context.Context, q *db.Queries) error {
			if c.keepSessionID != "" {
				return q.DeleteOtherUserSessions(ctx, db.DeleteOtherUserSessionsParams{
					UserID: userID, KeepSessionID: c.keepSessionID,
				})
			}
			return q.DeleteAllUserSessions(ctx, userID)
		}}, cleanupStep{"delete MFA login challenges", func(ctx context.Context, q *db.Queries) error {
			return q.DeleteUserMFAPending(ctx, userID)
		}})
	}
	if c.codes {
		steps = append(steps, cleanupStep{"delete authorization codes", func(ctx context.Context, q *db.Queries) error {
			_, err := q.DeleteUnconsumedUserAuthorizationCodes(ctx, userID)
			return err
		}})
	}
	if c.tokens {
		steps = append(steps, cleanupStep{"revoke tokens", func(ctx context.Context, q *db.Queries) error {
			return q.RevokeAllUserTokens(ctx, db.RevokeAllUserTokensParams{
				UserID: uuid.NullUUID{UUID: userID, Valid: true}, Reason: string(revokedLogout),
			})
		}})
	}
	if c.resetTokens {
		steps = append(steps, cleanupStep{"delete password reset tokens", func(ctx context.Context, q *db.Queries) error {
			return q.DeleteUserPasswordResetTokens(ctx, userID)
		}})
	}
	return steps
}

// endCredentials ends the user's credentials that c names, through q, and
// stops at the first failure. q is meant to be the transaction that writes the
// credential change itself (see inTx): then the change and its cleanup commit
// together or not at all, and a user is never told they were signed out
// everywhere when they were not.
func endCredentials(ctx context.Context, q *db.Queries, userID uuid.UUID, c credentialCleanup) error {
	for _, step := range c.steps(userID) {
		if err := step.run(ctx, q); err != nil {
			return fmt.Errorf("%s: %w", step.name, err)
		}
	}
	return nil
}

// endCredentialsBestEffort is endCredentials outside a transaction, for the
// account closures (deactivation, deletion): the account is already inactive
// when it runs, and an inactive account's leftovers are refused on use anyway
// (the refresh grant and the code exchange both check the user is active), so
// the closure is not undone because a cleanup step failed. Every step is tried;
// a failure is logged.
func (s *Server) endCredentialsBestEffort(ctx context.Context, caller string, userID uuid.UUID, c credentialCleanup) {
	for _, step := range c.steps(userID) {
		if err := step.run(ctx, s.datastore.Q); err != nil {
			log.Printf("[ERROR] %s: Failed to %s: %v", caller, step.name, err)
		}
	}
}

// inTx runs fn in one database transaction, committing if it returns nil and
// rolling back otherwise.
func (s *Server) inTx(ctx context.Context, fn func(q *db.Queries) error) error {
	tx, err := s.datastore.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(s.datastore.Q.WithTx(tx)); err != nil {
		return err
	}
	return tx.Commit()
}
