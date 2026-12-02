-- Record the address an email token was sent to.
--
-- A verification link used to mark verified whatever address the account
-- held when the link was clicked, not the address the link was mailed to.
-- Changing the email commits before the old links are deleted (a separate,
-- best-effort statement), so a link for an address you control could be used
-- to verify an address you don't -- and other apps (sensibility) hand out
-- accounts by verified email. Verification now succeeds only while the
-- account still holds the address the token records.
--
-- Nullable: password-reset tokens don't need it. Outstanding verification
-- links were issued without an address and cannot be bound, so they are
-- deleted; anyone mid-verification requests a new link.
ALTER TABLE auth_email_tokens ADD COLUMN email citext;

DELETE FROM auth_email_tokens WHERE token_type = 'verification';
