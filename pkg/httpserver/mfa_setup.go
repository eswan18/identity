package httpserver

import (
	"database/sql"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/eswan18/identity/pkg/auth"
	"github.com/eswan18/identity/pkg/db"
	"github.com/eswan18/identity/pkg/mfa"
	"github.com/eswan18/identity/pkg/views"
)

// mfaEnrollmentExpiresIn is how long a pending enrollment secret remains valid.
const mfaEnrollmentExpiresIn = 10 * time.Minute

// renderMFASetupError renders the setup page with only an error message (no QR).
func (s *Server) renderMFASetupError(w http.ResponseWriter, r *http.Request, msg string) {
	if err := views.MFASetup(views.MFASetupView{Error: msg, CSRFToken: s.ensureCSRFToken(w, r)}).Render(r.Context(), w); err != nil {
		log.Printf("[ERROR] renderMFASetupError: Failed to render MFA setup page: %v", err)
	}
}

// renderMFASetupPage renders the setup page for a given server-stored secret,
// reconstructing the QR code and provisioning URI from that exact secret so the
// displayed QR always matches the secret that will be validated.
func (s *Server) renderMFASetupPage(w http.ResponseWriter, r *http.Request, username, secret, errMsg string) {
	key, err := mfa.KeyFromSecret(username, secret)
	if err != nil {
		log.Printf("[ERROR] renderMFASetupPage: Failed to rebuild TOTP key: %v", err)
		s.renderMFASetupError(w, r, "Failed to generate MFA setup. Please try again.")
		return
	}

	qrCode, err := mfa.GenerateQRCode(key)
	if err != nil {
		log.Printf("[ERROR] renderMFASetupPage: Failed to generate QR code: %v", err)
		s.renderMFASetupError(w, r, "Failed to generate QR code. Please try again.")
		return
	}

	if err := views.MFASetup(views.MFASetupView{
		Error:           errMsg,
		QRCode:          qrCode,
		Secret:          secret,
		ProvisioningURI: mfa.GetProvisioningURI(key),
		CSRFToken:       s.ensureCSRFToken(w, r),
	}).Render(r.Context(), w); err != nil {
		log.Printf("[ERROR] renderMFASetupPage: Failed to render MFA setup page: %v", err)
	}
}

// HandleMFASetupGet displays the MFA setup page with QR code.
func (s *Server) HandleMFASetupGet(w http.ResponseWriter, r *http.Request) {
	user, ok := userFromContext(r.Context())
	if !ok {
		http.Redirect(w, r, "/oauth/login", http.StatusFound)
		return
	}

	// Check if MFA is already enabled
	if user.MfaEnabled {
		http.Redirect(w, r, "/oauth/account-settings", http.StatusFound)
		return
	}

	// Generate a new TOTP secret
	key, err := mfa.GenerateSecret(user.Username)
	if err != nil {
		log.Printf("[ERROR] HandleMFASetupGet: Failed to generate TOTP secret: %v", err)
		s.renderMFASetupError(w, r, "Failed to generate MFA secret. Please try again.")
		return
	}
	secret := mfa.GetSecret(key)

	// Persist the pending secret server-side, keyed to the user, so that the POST
	// validates the submitted code against a secret the client can neither choose
	// nor observe. The secret is never sent to the browser as a form value.
	if err := s.datastore.Q.CreateMFAEnrollmentPending(r.Context(), db.CreateMFAEnrollmentPendingParams{
		UserID:    user.ID,
		Secret:    secret,
		ExpiresAt: time.Now().Add(mfaEnrollmentExpiresIn),
	}); err != nil {
		log.Printf("[ERROR] HandleMFASetupGet: Failed to store pending MFA secret: %v", err)
		s.renderMFASetupError(w, r, "Failed to start MFA setup. Please try again.")
		return
	}

	s.renderMFASetupPage(w, r, user.Username, secret, "")
}

// HandleMFASetupPost verifies the TOTP code and enables MFA.
func (s *Server) HandleMFASetupPost(w http.ResponseWriter, r *http.Request) {
	user, ok := userFromContext(r.Context())
	if !ok {
		http.Redirect(w, r, "/oauth/login", http.StatusFound)
		return
	}

	// Check if MFA is already enabled
	if user.MfaEnabled {
		http.Redirect(w, r, "/oauth/account-settings", http.StatusFound)
		return
	}

	code := r.FormValue("code")

	// Load the pending secret from server-side storage (NOT the form). This is the
	// only secret we will validate against or enable.
	pending, err := s.datastore.Q.GetMFAEnrollmentPending(r.Context(), user.ID)
	if err != nil {
		// No valid pending secret: enrollment was never started, or it expired while
		// the user entered their code. Send them back to GET to start fresh so a new
		// secret and QR are generated together.
		s.debugf("HandleMFASetupPost: No valid pending MFA secret for user %s: %v", user.Username, err)
		http.Redirect(w, r, "/oauth/mfa-setup", http.StatusFound)
		return
	}

	// Enrolling a second factor needs the current password, as disabling one
	// does. Without it, anyone holding a stolen session could enroll an
	// authenticator of their own and lock the account's owner out of it. The
	// password is checked before the code, so a session alone is not even a
	// code oracle. The checks and messages mirror HandleMFADisablePost; the
	// page re-rendered is the setup page, with the same pending secret, so the
	// user can correct the password without scanning a new QR code.
	password := r.FormValue("password")
	if password == "" {
		s.renderMFASetupPage(w, r, user.Username, pending.Secret, "Password is required to enable MFA")
		return
	}
	valid, err := auth.VerifyPassword(password, user.PasswordHash)
	if err != nil {
		log.Printf("[ERROR] HandleMFASetupPost: Failed to verify password: %v", err)
		s.renderMFASetupPage(w, r, user.Username, pending.Secret, "An error occurred")
		return
	}
	if !valid {
		w.WriteHeader(http.StatusUnauthorized)
		s.renderMFASetupPage(w, r, user.Username, pending.Secret, "Password is incorrect")
		return
	}

	if code == "" {
		s.renderMFASetupPage(w, r, user.Username, pending.Secret, "Please enter the verification code from your authenticator app.")
		return
	}

	// Enrollment draws on the same budget. The win here is smaller -- the secret
	// is server-generated, so guessing a code only completes an enrollment the
	// attacker cannot use -- but it is still an unbounded per-account code
	// oracle, and enabling MFA against a secret nobody holds would lock the
	// account's owner out of their own second factor.
	if !s.chargeMFAAttempt(user.ID) {
		w.WriteHeader(http.StatusTooManyRequests)
		s.renderMFASetupPage(w, r, user.Username, pending.Secret,
			"Too many incorrect codes. Please wait a few minutes and try again.")
		return
	}
	// Validate the TOTP code against the server-stored secret.
	if !mfa.ValidateCode(pending.Secret, code) {
		// Re-render using the SAME server-stored secret so the displayed QR and the
		// secret being validated stay consistent across retries.
		s.renderMFASetupPage(w, r, user.Username, pending.Secret, "Invalid verification code. Please try again.")
		return
	}
	s.clearMFAAttempts(user.ID)

	// Enabling MFA is a credential change: whatever signed in with the password
	// alone must sign in again with the second factor. End every other session
	// (and MFA login challenge), every unexchanged authorization code and every
	// token. The session that enabled MFA is kept, unlike a password change,
	// which signs out even its own: this one has just proven both the password
	// and the new factor.
	cleanup := credentialCleanup{sessions: true, codes: true, tokens: true}
	// Keep it by the id its row stores, read back through GetSession, rather
	// than by the cookie's value: the comparison in DeleteOtherUserSessions is
	// then between stored values, which stays right if session ids are stored
	// hashed, and getSessionFromCookie knows the cookie's current name.
	if sess, err := s.getSessionFromCookie(r); err == nil {
		if row, err := s.datastore.Q.GetSession(r.Context(), sess.ID); err == nil {
			cleanup.keepSessionID = row.ID
		}
	}
	// Enable MFA with the server-stored secret, consume that pending secret
	// (single use), and do the cleanup, in one transaction: MFA is never on
	// with the old sessions and tokens still alive.
	err = s.inTx(r.Context(), func(q *db.Queries) error {
		if err := q.EnableMFA(r.Context(), db.EnableMFAParams{
			ID:        user.ID,
			MfaSecret: sql.NullString{String: pending.Secret, Valid: true},
		}); err != nil {
			return fmt.Errorf("enable MFA: %w", err)
		}
		if err := q.DeleteMFAEnrollmentPending(r.Context(), user.ID); err != nil {
			return fmt.Errorf("delete pending MFA secret: %w", err)
		}
		return endCredentials(r.Context(), q, user.ID, cleanup)
	})
	if err != nil {
		log.Printf("[ERROR] HandleMFASetupPost: Failed to enable MFA: %v", err)
		w.WriteHeader(http.StatusInternalServerError)
		s.renderMFASetupPage(w, r, user.Username, pending.Secret, "Failed to enable MFA. Please try again.")
		return
	}

	s.debugf("HandleMFASetupPost: MFA enabled for user: %s", user.Username)

	// Redirect to account settings with success message
	http.Redirect(w, r, "/oauth/account-settings?mfa_enabled=true", http.StatusFound)
}

// HandleMFADisablePost disables MFA for the user.
func (s *Server) HandleMFADisablePost(w http.ResponseWriter, r *http.Request) {
	user, ok := userFromContext(r.Context())
	if !ok {
		http.Redirect(w, r, "/oauth/login", http.StatusFound)
		return
	}

	// Check if MFA is enabled
	if !user.MfaEnabled {
		http.Redirect(w, r, "/oauth/account-settings", http.StatusFound)
		return
	}

	password := r.FormValue("password")
	code := r.FormValue("code")

	// Validate password
	if password == "" {
		s.renderAccountSettings(w, r, views.AccountSettingsView{
			Username:   user.Username,
			Email:      user.Email,
			MfaEnabled: user.MfaEnabled,
			Error:      "Password is required to disable MFA",
		})
		return
	}

	valid, err := auth.VerifyPassword(password, user.PasswordHash)
	if err != nil {
		log.Printf("[ERROR] HandleMFADisablePost: Failed to verify password: %v", err)
		s.renderAccountSettings(w, r, views.AccountSettingsView{
			Username:   user.Username,
			Email:      user.Email,
			MfaEnabled: user.MfaEnabled,
			Error:      "An error occurred",
		})
		return
	}
	if !valid {
		w.WriteHeader(http.StatusUnauthorized)
		s.renderAccountSettings(w, r, views.AccountSettingsView{
			Username:   user.Username,
			Email:      user.Email,
			MfaEnabled: user.MfaEnabled,
			Error:      "Password is incorrect",
		})
		return
	}

	// Validate MFA code
	if code == "" || !user.MfaSecret.Valid {
		s.renderAccountSettings(w, r, views.AccountSettingsView{
			Username:   user.Username,
			Email:      user.Email,
			MfaEnabled: user.MfaEnabled,
			Error:      "MFA code is required to disable MFA",
		})
		return
	}

	// Same per-account budget as the login-time check. This endpoint is a TOTP
	// oracle too, and a better target than the login one: succeeding here does
	// not just get past the second factor, it removes it. The argument in
	// mfa_throttle.go that the per-IP limiter is not a bound applies verbatim,
	// so leaving this path unthrottled would have contradicted the reasoning for
	// throttling the other.
	if !s.chargeMFAAttempt(user.ID) {
		w.WriteHeader(http.StatusTooManyRequests)
		s.renderAccountSettings(w, r, views.AccountSettingsView{
			Username:   user.Username,
			Email:      user.Email,
			MfaEnabled: user.MfaEnabled,
			Error:      "Too many incorrect codes. Please wait a few minutes and try again.",
		})
		return
	}
	if !mfa.ValidateCode(user.MfaSecret.String, code) {
		w.WriteHeader(http.StatusUnauthorized)
		s.renderAccountSettings(w, r, views.AccountSettingsView{
			Username:   user.Username,
			Email:      user.Email,
			MfaEnabled: user.MfaEnabled,
			Error:      "Invalid MFA code",
		})
		return
	}
	s.clearMFAAttempts(user.ID)

	// Disable MFA. Disabling it is a credential change too, so, as with the
	// others, no authorization code issued before it can be exchanged after
	// it; the codes go in the same transaction. Sessions and tokens are left
	// alone: they were established with a stronger sign-in than the account
	// now requires.
	err = s.inTx(r.Context(), func(q *db.Queries) error {
		if err := q.DisableMFA(r.Context(), user.ID); err != nil {
			return fmt.Errorf("disable MFA: %w", err)
		}
		return endCredentials(r.Context(), q, user.ID, credentialCleanup{codes: true})
	})
	if err != nil {
		log.Printf("[ERROR] HandleMFADisablePost: Failed to disable MFA: %v", err)
		s.renderAccountSettings(w, r, views.AccountSettingsView{
			Username:   user.Username,
			Email:      user.Email,
			MfaEnabled: user.MfaEnabled,
			Error:      "Failed to disable MFA. Please try again.",
		})
		return
	}

	s.debugf("HandleMFADisablePost: MFA disabled for user: %s", user.Username)

	// Redirect to account settings with success message
	http.Redirect(w, r, "/oauth/account-settings?mfa_disabled=true", http.StatusFound)
}
