-- Verification links issued after the up migration remain usable by the
-- previous code (which ignores the address); only the column goes.
ALTER TABLE auth_email_tokens DROP COLUMN email;
