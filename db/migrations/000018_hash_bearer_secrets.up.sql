-- Store bearer secrets as SHA-256 hashes instead of the values themselves.
--
-- Session IDs, authorization codes, refresh tokens and MFA-pending IDs are
-- each, on their own, enough to act as a user: a session ID is the
-- session_id cookie, a refresh token mints access tokens (a public client
-- needs nothing else), and so on. Stored raw, anyone who could read the
-- database -- a dump, a Neon branch, the staging database (periodically a copy
-- of prod's) and every preview branch cut from it -- could use them against
-- production. Client secrets (000010) and email tokens were already hashed;
-- this does the same for the rest.
--
-- bearer_hash is what every query applies to the value it is given (see
-- db/queries/auth.sql), so the Go code keeps passing the raw value and never
-- sees the hash. These are 256-bit random values, so an unsalted, fast hash is
-- enough: there is nothing to brute-force. Existing rows are hashed in place,
-- so live sessions and tokens keep working once the new code is serving.
-- IMMUTABLE although convert_to is only STABLE (it depends on the server
-- encoding): converting to a fixed encoding, UTF8, gives the same bytes for
-- the same text, and IMMUTABLE lets the planner fold bearer_hash($1) to a
-- constant and use each column's index.
CREATE FUNCTION bearer_hash(secret text) RETURNS text
    LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE
    AS $$ SELECT encode(sha256(convert_to(secret, 'UTF8')), 'hex') $$;

UPDATE auth_sessions SET id = bearer_hash(id);
UPDATE oauth_authorization_codes SET code = bearer_hash(code);
UPDATE oauth_tokens SET refresh_token = bearer_hash(refresh_token) WHERE refresh_token IS NOT NULL;
UPDATE auth_mfa_pending SET id = bearer_hash(id);
