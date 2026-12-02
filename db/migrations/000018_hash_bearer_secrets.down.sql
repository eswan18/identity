-- The hashes cannot be turned back into the values the previous code looks
-- up by, so rolling back ends every session, pending code and MFA challenge,
-- and retires every refresh token (the access tokens on those rows stay valid
-- until they expire, within the hour). Everyone signs in again.
--
-- Clearing rather than leaving the hashes also keeps up-down-up correct: a
-- second up must not hash an already-hashed value.
DELETE FROM auth_sessions;
DELETE FROM oauth_authorization_codes;
DELETE FROM auth_mfa_pending;
UPDATE oauth_tokens
SET refresh_token = NULL,
    revoked_at = COALESCE(revoked_at, now()),
    revoked_reason = COALESCE(revoked_reason, 'migration_rollback')
WHERE refresh_token IS NOT NULL;

DROP FUNCTION bearer_hash(text);
