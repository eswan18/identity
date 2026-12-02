package httpserver

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"log"
	"net/http"
	"time"

	"github.com/eswan18/identity/pkg/db"
	"github.com/eswan18/identity/pkg/email"
	"github.com/eswan18/identity/pkg/views"
	"github.com/google/uuid"
)

const (
	tokenTypeVerification = "verification"
	verificationTokenTTL  = 24 * time.Hour
)

// generateVerificationToken generates a random token and returns both the raw token
// (to send to user) and its SHA-256 hash (to store in DB).
func generateVerificationToken() (rawToken string, tokenHash string, err error) {
	// Generate 32 bytes of random data
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		return "", "", fmt.Errorf("failed to generate random token: %w", err)
	}

	// Encode to hex for URL-safe token
	rawToken = hex.EncodeToString(tokenBytes)

	// Hash for storage
	hash := sha256.Sum256([]byte(rawToken))
	tokenHash = hex.EncodeToString(hash[:])

	return rawToken, tokenHash, nil
}

// hashToken hashes a raw token for lookup.
func hashToken(rawToken string) string {
	hash := sha256.Sum256([]byte(rawToken))
	return hex.EncodeToString(hash[:])
}

// sendVerificationEmail generates a token and sends a verification email to the user.
func (s *Server) sendVerificationEmail(ctx context.Context, userID uuid.UUID, userEmail, username string) error {
	// Delete any existing verification tokens for this user
	if err := s.datastore.Q.DeleteUserEmailTokens(ctx, db.DeleteUserEmailTokensParams{
		UserID:    userID,
		TokenType: tokenTypeVerification,
	}); err != nil {
		log.Printf("Warning: failed to delete existing email tokens: %v", err)
	}

	// Generate new token
	rawToken, tokenHash, err := generateVerificationToken()
	if err != nil {
		return fmt.Errorf("failed to generate verification token: %w", err)
	}

	// Store hashed token in DB
	expiresAt := time.Now().Add(verificationTokenTTL)
	if err := s.datastore.Q.CreateEmailToken(ctx, db.CreateEmailTokenParams{
		UserID:    userID,
		TokenHash: tokenHash,
		TokenType: tokenTypeVerification,
		ExpiresAt: expiresAt,
		Email:     sql.NullString{String: userEmail, Valid: true},
	}); err != nil {
		return fmt.Errorf("failed to store verification token: %w", err)
	}

	// Build verification URL
	verifyURL := fmt.Sprintf("%s/oauth/verify-email?token=%s", s.config.JWTIssuer, rawToken)

	// Send email
	msg := email.Message{
		To:      userEmail,
		Subject: "Verify your email address",
		HTML:    buildVerificationEmailHTML(username, verifyURL),
		Text:    buildVerificationEmailText(username, verifyURL),
	}

	if err := s.emailSender.Send(ctx, msg); err != nil {
		return fmt.Errorf("failed to send verification email: %w", err)
	}

	return nil
}

// buildVerificationEmailHTML renders the verification email body.
//
// Every interpolated value is HTML-escaped. auth.ValidateUsername already
// restricts usernames to [A-Za-z0-9_], so nothing reaching %s here should
// contain markup -- but this is the sink, and a sink that escapes is not
// dependent on a validator three layers away staying correct. Accounts created
// before that validator existed can still hold arbitrary usernames, and this is
// what makes those safe to render.
//
// The URL is escaped for the same reason. It is built from config.JWTIssuer
// plus a hex token so it cannot currently carry markup, and escaping is the
// correct encoding for an href regardless: a literal "&" inside an attribute
// belongs there as "&amp;", which mail clients decode back.
func buildVerificationEmailHTML(username, verifyURL string) string {
	username = html.EscapeString(username)
	verifyURL = html.EscapeString(verifyURL)
	return fmt.Sprintf(`<!DOCTYPE html>
<html>
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
</head>
<body style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; line-height: 1.6; color: #333; max-width: 600px; margin: 0 auto; padding: 20px;">
    <h1 style="color: #1a1a1a;">Verify your email address</h1>
    <p>Hi %s,</p>
    <p>Please click the button below, then confirm on the page it opens, to verify your email address:</p>
    <p style="margin: 30px 0;">
        <a href="%s" style="background-color: #4F46E5; color: white; padding: 12px 24px; text-decoration: none; border-radius: 6px; display: inline-block;">Verify Email</a>
    </p>
    <p>Or copy and paste this link into your browser:</p>
    <p style="word-break: break-all; color: #666;">%s</p>
    <p>This link will expire in 24 hours.</p>
    <hr style="border: none; border-top: 1px solid #eee; margin: 30px 0;">
    <p style="color: #666; font-size: 14px;">If you didn't create an account, you can safely ignore this email.</p>
</body>
</html>`, username, verifyURL, verifyURL)
}

func buildVerificationEmailText(username, verifyURL string) string {
	return fmt.Sprintf(`Verify your email address

Hi %s,

Please open the link below, then confirm on the page it opens, to verify your email address:

%s

This link will expire in 24 hours.

If you didn't create an account, you can safely ignore this email.
`, username, verifyURL)
}

// invalidVerificationLink is the message for a link that is unknown, used or
// expired.
const invalidVerificationLink = "This verification link is invalid, has already been used, or has expired. Please request a new verification email."

// staleVerificationLink is the message for a link sent to an address the
// account no longer holds.
const staleVerificationLink = "This link was sent to an email address that is no longer on this account. Please request a new verification email."

// HandleVerifyEmail handles the email verification link click (GET). It only
// shows a confirmation page: verifying is a POST (HandleVerifyEmailPost), so
// link-following mail scanners verify nothing, and the reader sees which
// account and address they are confirming.
func (s *Server) HandleVerifyEmail(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("token")
	if token == "" {
		s.renderError(w, http.StatusBadRequest, "Invalid Verification Link", "The verification link is invalid or malformed.", "")
		return
	}

	view, err := s.datastore.Q.GetVerificationTokenView(r.Context(), hashToken(token))
	if err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			log.Printf("HandleVerifyEmail: look up token: %v", err)
		}
		s.renderError(w, http.StatusBadRequest, "Invalid or Expired Link", invalidVerificationLink, "")
		return
	}
	if !view.TokenEmail.Valid {
		// Issued before links were bound to an address (by a pod still on the
		// previous release); it can't verify anything, so treat it as invalid.
		s.renderError(w, http.StatusBadRequest, "Invalid or Expired Link", invalidVerificationLink, "")
		return
	}
	if !view.AddressCurrent {
		s.renderError(w, http.StatusBadRequest, "Email Address Changed", staleVerificationLink, "")
		return
	}

	// The page carries the token; keep it out of caches.
	w.Header().Set("Cache-Control", "no-store")

	_ = views.VerifyEmail(views.VerifyEmailView{
		Token:     token,
		Email:     view.TokenEmail.String,
		Username:  view.Username,
		CSRFToken: s.ensureCSRFToken(w, r),
	}).Render(r.Context(), w)
}

// HandleVerifyEmailPost verifies the account's email. The token is spent and
// the account marked verified in one transaction, and only if the account
// still holds the address the token was sent to -- so a link for one address
// can never verify another, however the email was changed in between.
func (s *Server) HandleVerifyEmailPost(w http.ResponseWriter, r *http.Request) {
	token := r.PostFormValue("token")
	if token == "" {
		s.renderError(w, http.StatusBadRequest, "Invalid Verification Link", "The verification link is invalid or malformed.", "")
		return
	}

	tx, err := s.datastore.DB.BeginTx(r.Context(), nil)
	if err != nil {
		log.Printf("HandleVerifyEmailPost: begin: %v", err)
		s.renderError(w, http.StatusInternalServerError, "Verification Failed", "An error occurred while verifying your email. Please try again later.", "")
		return
	}
	defer func() { _ = tx.Rollback() }()
	q := s.datastore.Q.WithTx(tx)

	spent, err := q.ConsumeVerificationToken(r.Context(), hashToken(token))
	if err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			log.Printf("HandleVerifyEmailPost: consume token: %v", err)
		}
		s.renderError(w, http.StatusBadRequest, "Invalid or Expired Link", invalidVerificationLink, "")
		return
	}
	if !spent.Email.Valid {
		// Unbound (see HandleVerifyEmail): it can't verify anything. Returning
		// rolls the consume back, which is harmless; the token expires.
		s.renderError(w, http.StatusBadRequest, "Invalid or Expired Link", invalidVerificationLink, "")
		return
	}
	verified, err := q.SetEmailVerifiedForAddress(r.Context(), db.SetEmailVerifiedForAddressParams{
		UserID: spent.UserID,
		Email:  spent.Email.String,
	})
	if err != nil {
		log.Printf("HandleVerifyEmailPost: set verified: %v", err)
		s.renderError(w, http.StatusInternalServerError, "Verification Failed", "An error occurred while verifying your email. Please try again later.", "")
		return
	}
	// Commit even when nothing was verified: the stale token stays spent.
	if err := tx.Commit(); err != nil {
		log.Printf("HandleVerifyEmailPost: commit: %v", err)
		s.renderError(w, http.StatusInternalServerError, "Verification Failed", "An error occurred while verifying your email. Please try again later.", "")
		return
	}
	if verified == 0 {
		s.renderError(w, http.StatusBadRequest, "Email Address Changed", staleVerificationLink, "")
		return
	}

	http.Redirect(w, r, "/oauth/login?email_verified=true", http.StatusFound)
}

// HandleResendVerification handles requests to resend the verification email.
func (s *Server) HandleResendVerification(w http.ResponseWriter, r *http.Request) {
	// The active user is resolved by the requireActiveUser middleware and stored
	// in the request context.
	user, ok := userFromContext(r.Context())
	if !ok {
		http.Redirect(w, r, "/oauth/login", http.StatusFound)
		return
	}

	// Check if already verified
	if user.EmailVerified {
		http.Redirect(w, r, "/oauth/account-settings?success=email_already_verified", http.StatusFound)
		return
	}

	// Shares change-email's budget: limiting only that one would leave the same
	// relay intact, since an account can point its address at a victim once and
	// then resend indefinitely.
	if !s.allowVerificationMail(user.ID) {
		http.Redirect(w, r, "/oauth/account-settings?error=verification_rate_limited", http.StatusFound)
		return
	}

	// Send verification email
	if err := s.sendVerificationEmail(r.Context(), user.ID, user.Email, user.Username); err != nil {
		log.Printf("Failed to send verification email: %v", err)
		http.Redirect(w, r, "/oauth/account-settings?error=email_send_failed", http.StatusFound)
		return
	}

	http.Redirect(w, r, "/oauth/account-settings?success=verification_sent", http.StatusFound)
}

// renderError renders the error page with the given parameters.
func (s *Server) renderError(w http.ResponseWriter, statusCode int, title, message, redirectURI string) {
	w.WriteHeader(statusCode)
	if err := views.Error(views.ErrorView{
		Title:       title,
		Message:     message,
		RedirectURI: redirectURI,
	}).Render(context.Background(), w); err != nil {
		http.Error(w, "An error occurred", http.StatusInternalServerError)
	}
}
