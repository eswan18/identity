# Client Application Integration Guide

This guide explains how to integrate your application with this Identity Provider (IdP), including how to handle user authentication, store user data, and manage authorization (roles/permissions) within your app.

## Key Concepts

### Authentication vs Authorization

- **Authentication (AuthN):** "Who is this user?" — handled by this IdP
- **Authorization (AuthZ):** "What can this user do in my app?" — handled by your app

This IdP authenticates users and tells your app *who* they are. Your app decides what permissions they have.

## Step 1: Register Your Client Application

Before integrating, register your app as an OAuth client:

```shell
./identity-cli client create \
  --name "My App" \
  --redirect-uris "https://myapp.com/oauth/callback" \
  --scopes "openid,profile,email"
```

Save the returned `client_id` (and `client_secret` if using `--confidential`).

A native app that listens on a loopback port chosen at run time registers the
URI without a port, e.g. `http://localhost/callback` or
`http://127.0.0.1/callback`, and may then use any port (RFC 8252 §7.3). Only the
port may differ: the host must be the one registered (`localhost` does not match
`127.0.0.1`), and https and custom-scheme URIs always match exactly.

A client registered like this, with no `--default-resource`, gets access tokens
for identity itself (`aud` is identity's issuer). That is right for an app that
only signs users in and reads their profile from the ID token or
`/oauth/userinfo`.

If your app sends its access token to an API, register that API as a
**resource** once, and make it the client's default resource. The resource's
URI becomes the token's `aud`, which the API checks:

```shell
./identity-cli resource create \
  --uri "https://api.myapp.com" \
  --name "My App API"

./identity-cli client create \
  --name "My App" \
  --redirect-uris "https://myapp.com/oauth/callback" \
  --scopes "openid,profile,email" \
  --default-resource "https://api.myapp.com"
```

New resource URIs must be `https`, and are stored in canonical form (lowercase
scheme and host, no default port, no trailing slash). An existing client's
default can be changed with `client update --default-resource <uri>` or removed
with `client update --clear-default-resource`; either affects tokens issued from
then on, since a refresh keeps the resource its original token was for.
Register resources and clients in **production identity only**, then refresh
staging from prod using the operator workflow. Do not maintain separate staging
registrations: that database is periodically replaced by a copy of prod's.

### Asking for a resource by name (RFC 8707)

A client that needs tokens for more than one API, or for an API that is not its
default (an MCP client such as Claude Code, say), names the API with the
`resource` parameter. The API must be a registered resource, and the client
must be allowed it: its default resource always is, and others are listed on
the client's allow-list. A resource can also define **scopes** of its own, each
with the sentence the consent screen shows for it:

```shell
./identity-cli resource create \
  --uri "https://sensibility.money/mcp" --name "Sensibility" \
  --scope "sensibility:read=Read your accounts and balances" \
  --scope "sensibility:write=Change your accounts and balances"

./identity-cli client create \
  --name "Claude Code" \
  --redirect-uris "http://localhost/callback" \
  --scopes "sensibility:read,sensibility:write" \
  --resources "https://sensibility.money/mcp"
```

`client update` edits the allow-list with `--resources` (replace),
`--add-resources` and `--remove-resources`; `resource update` changes a
resource's name, scopes (`--scope`, `--add-scope`, `--remove-scope`) and
`--dynamic-clients`; `resource delete` refuses while any client still names
the resource. `client get` and `resource get` show who uses what.

On the wire:

- **`/oauth/authorize`**: add `resource=<uri>`. At most one value. It is
  compared in canonical form, so `HTTPS://Sensibility.money/mcp/` names
  `https://sensibility.money/mcp`. Without it, the request is for the client's
  default resource (or for identity itself if it has none) -- exactly what
  every client got before this parameter existed.
- **Scopes**: each requested scope must be one of identity's own (`openid`,
  `profile`, `email`, `offline_access`) or one the requested resource defines,
  and, apart from `offline_access`, also be in the client's `--scopes`. A
  request for no resource may ask only for identity's scopes. A scope another
  resource defines does not count, even under the same name.
- **`/oauth/token`, code exchange and refresh**: the resource was fixed when
  the user consented. `resource` is optional here; if sent, it must name that
  same resource (for a grant with no resource it must be left out). A refresh
  can never move a grant to another resource.
- **`/oauth/token`, `client_credentials`**: `resource` is resolved as on
  authorize (allow-list, else the default, else identity itself).
- The access token's `aud` is `["<resource uri>"]`.

Errors:

| Where | Error | When |
|-------|-------|------|
| authorize (redirected to you, with `state` and `iss`) | `invalid_target` | more than one `resource`; not an absolute URI, or has a fragment; not registered; not allowed for your client (unknown and not-allowed look the same) |
| authorize | `invalid_scope` | a scope that is neither identity's nor the requested resource's, or not in your client's allowed scopes |
| token (400 JSON) | `invalid_target` | `resource` differs from the code's or refresh token's resource, or is sent for a grant with none; for `client_credentials`, as on authorize |

A rejected token request does not spend the code or refresh token; retry it
without the bad `resource`.

Consent is remembered per resource: a user who approved your app for one
resource is asked again the first time it asks for another. The consent screen
shows the resource's name and host, each scope's description, and the host the
answer is sent to; when **every** redirect URI of the client is a loopback one
it also warns the user that the app runs on their computer.

### Clients identified by a metadata document (CIMD)

Some clients are never registered by hand. Claude (claude.ai), Claude Code and ChatGPT
identify themselves with a **Client ID Metadata Document**
([draft-ietf-oauth-client-id-metadata-document-02](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-02)):
their `client_id` is an https URL, and the JSON document served there lists
their name and redirect URIs. Claude Code's is
`https://claude.ai/oauth/claude-code-client-metadata`.

**Which documents identity accepts.** Only those on hosts in
`CIMD_ALLOWED_HOSTS` (comma-separated; `claude.ai,chatgpt.com` in staging and prod). With
the variable empty, CIMD is off: an https `client_id` is an unknown client and
nothing is fetched. The host check happens before any network activity, so a
`client_id` on any other host costs identity nothing. Widening the list is a
config change, and the decision to make (spec decision 1; #146).

The document itself must be served at exactly its `client_id` URL (no query, no
port, lowercase host), over https, as JSON of at most 5 KB, answering within
5 s with a 200 and no redirect; identity refuses to fetch from private,
loopback or other special-use addresses. It must contain `client_id` equal to
that URL, `client_name` and `redirect_uris` (each https, or a loopback http URI
as in Step 1), and no `client_secret`; `token_endpoint_auth_method`, if
present without `token_endpoint_auth_methods_supported`, must be `none`.
When the plural field is present, it must be a non-empty array of non-empty
strings containing `none`; identity uses that mutually supported method, even
when the legacy singular preference is `private_key_jwt`. The singular field,
if supplied, must still be a non-empty string. Identity does not implement
private-key JWT authentication and does not fetch a document's `jwks_uri`.
This accepts ChatGPT's metadata at `https://chatgpt.com/oauth/client.json`
(and callback-specific documents on the same host) as a public PKCE client.
No manual client registration or client secret is needed. These clients remain
untrusted and require user consent, just like Claude. See OpenAI's
[authentication requirements](https://developers.openai.com/plugins/build/auth).

To test ChatGPT after deployment, choose OAuth/CIMD when adding the MCP URL.
The resource must already allow dynamic clients and define the requested scopes.
Identity advertises `none`, S256 PKCE, and issuer-bound authorization responses,
so ChatGPT can use its stable document and exchange the code without a secret.
Both the updated image and `CIMD_ALLOWED_HOSTS` must be active in the running
pods; a ConfigMap sync alone does not restart them. Promote identity through the
normal staging-to-production workflow before testing the hosted ChatGPT client.
An actual ChatGPT sign-in and MCP tool call remain the final interoperability
check; the automated tests use a captured document and local OAuth flows.

Identity caches a valid document for its
`Cache-Control: max-age`, clamped to between 5 minutes and 24 hours, and never
caches a failure.

**What identity does with it.** The first time a client is seen, identity
stores it as an ordinary client row (`kind` = `cimd`, the URL as `client_id`,
the document's name and redirect URIs, public, no default resource), and keeps
the row in step with each later fetch. `identity-cli client list` lists these
too, and `client get` shows their kind. Edit the document, not the row: the
next fetch overwrites it, and `identity-cli` (`client update` and the panel
alike) refuses to edit it. If a re-fetched document lists different redirect URIs, every user's
remembered consent for that client is forgotten, so each is asked again, and
every grant made under the old ones goes with it: live tokens are revoked
(`revoked_reason = 'client_redirects_changed'`, so refreshes fail) and
unexchanged codes are deleted. Such a client can never be marked trusted.

Such a client:

- authenticates at `/oauth/token` with `client_id` alone (`none`) and PKCE; a
  `client_secret` is refused, and so is `client_credentials`
  (`unauthorized_client`);
- may request any resource registered with `--dynamic-clients`
  (`identity-cli resource update <uri> --dynamic-clients`), and no other
  (`invalid_target`);
- may ask for identity's user scopes (`openid`, `profile`, `email`,
  `offline_access`) and the requested resource's scopes; with no `resource`,
  identity's alone (`invalid_scope` otherwise);
- is matched against the redirect URIs its document lists, loopback port
  leniency included (Claude Code registers `http://localhost/callback` with no
  port and calls back on a port it picks);
- always sees the consent screen the first time for each resource. The screen
  names the **host of the `client_id`** ("claude.ai") as the app, since that is
  the one thing identity can vouch for, and shows the document's
  `client_name` only beneath it, as what the app "calls itself".

If the document cannot be fetched, or is invalid, the client is unknown for as
long as that lasts: `/oauth/authorize` and the consent page show an error page
(never a redirect, since the redirect URI cannot be verified), and
`/oauth/token` answers `invalid_client`. Identity logs why
(`cimd: client … refused: …`). Tokens already issued keep working at the APIs
that accept them; refreshing them waits for the document to come back.

**How Claude connects.** Claude discovers identity from the MCP server's
protected resource metadata, reads identity's metadata (which advertises
`client_id_metadata_document_supported: true` when CIMD is on, and
`token_endpoint_auth_methods_supported` including `none`), and starts an
authorization-code flow with its document URL as `client_id`,
`resource=<the MCP server's URI>` and the resource's scopes plus
`offline_access`. Nothing needs registering on identity's side except the
resource, with `--dynamic-clients`, in both identity databases.

## Step 2: Implement the OAuth Flow

See the main [README](../README.md#oauth-flow-example) for the full OAuth/PKCE flow. In summary:

1. Redirect user to `/oauth/authorize` with your `client_id` and PKCE challenge
2. User logs in (and enters MFA code if they have two-factor authentication enabled)
3. User is redirected back with an authorization code (or an error), plus
   `state` if you sent one and always `iss`, identity's issuer (RFC 9207). A
   client that talks to more than one authorization server should check `iss`
   equals the issuer it sent the user to; one that talks only to identity can
   ignore it.
4. Exchange the code for tokens at `/oauth/token`
5. Use the access token to call `/oauth/userinfo` or your own APIs

**Note:** MFA is handled entirely within the IdP. Your client application doesn't need to do anything special — the user will be prompted for their MFA code during the login flow before being redirected back to your app.

## Step 3: Understanding the Access Token

The access token is a JWT in the RFC 9068 profile. Its header carries
`"typ": "at+jwt"` (ID tokens do not), and it contains these claims:

| Claim | Description | Example |
|-------|-------------|---------|
| `sub` | User's unique ID (UUID) | `550e8400-e29b-41d4-a716-446655440000` |
| `aud` | The resource the token is for: a one-element array holding the resource the request named, else your client's default resource URI, or identity's issuer if it has neither. **Not** your client_id (that is the ID token's `aud`) | `["https://api.myapp.com"]` |
| `client_id` | The client_id of the app the token was issued to | `my-app-client-id` |
| `scope` | Granted scopes (space-separated) | `openid profile email` |
| `username` | User's username | `alice` |
| `email` | User's email address | `alice@example.com` |
| `email_verified` | Whether that address is verified | `true` |
| `iss` | Issuer URL | `https://identity.example.com` |
| `exp` / `iat` | Expiry and issue timestamps | `1699900800` |
| `jti` | Unique token ID | `5f1c…` |

`aud` is always a JSON array, also on client-credentials tokens (which used to
carry a bare string); standard JWT libraries, PyJWT included, accept either
form when checking it.

**If you run an API that accepts these tokens:** verify the signature against
`/.well-known/jwks.json`, then check `iss`, `exp`, and that `aud` contains
**your** resource URI and nothing you don't expect. Checking `typ` is
`at+jwt` as well stops an ID token (signed by the same key) being presented
as an access token.

**Important:** Use the `sub` claim as the stable user identifier. Email and username can change; `sub` never will.

**`/oauth/userinfo`** answers only for an access token whose scope includes
`openid`. Any other token gets `401` with `error="invalid_token"`.

## Step 3b: Refreshing Tokens (and when NOT to log the user out)

Refresh is a **grant type on `/oauth/token`**, not a separate endpoint. There is
no `/oauth/refresh` — post `grant_type=refresh_token` to the same URL you used
for the code exchange. Prefer reading `token_endpoint` from
`/.well-known/openid-configuration` over hardcoding the path.

Refresh tokens are **single-use**: a successful refresh returns a new one and
revokes the old. Store the new one before the next request goes out, and
serialise concurrent refreshes so two in-flight requests do not both spend the
same token.

Presenting a refresh token that a refresh **already spent** is treated as theft
(RFC 9700 §4.14.2): identity cannot tell which holder is legitimate, so it
revokes every token descended from that sign-in — the newest refresh token and
its access token included — and answers `invalid_grant`. There is no grace
window. So two concurrent refreshes of one token end the sign-in (one succeeds,
the other trips this and revokes what the first got), and so does retrying a
refresh whose first attempt actually completed but whose response you never
received. Keep one refresh in flight per token, and give it a generous timeout.
A token revoked any other way (sign-out, `/oauth/revoke`) is just refused.

However often it is refreshed, a sign-in's tokens stop refreshing **90 days**
after the sign-in (`invalid_grant`); the user signs in again.

### Deciding whether a failed refresh ends the session

This is the part clients get wrong, and getting it wrong is expensive: treat
every failure as fatal and a brief blip here signs out every user at once, each
still holding a perfectly valid refresh token.

**Only end the session when we say the grant is finished.** Read the `error`
code in the response body — not the HTTP status alone:

| Response | Meaning | End the session? |
|----------|---------|------------------|
| `400` + `invalid_grant` | Token revoked, expired, already used (which also revokes the rest of its sign-in), past its sign-in's 90 days, or issued to another client | **Yes** |
| `400` + `invalid_scope` | Token carries scopes it may not refresh with; it is refused without being consumed, so it will never succeed | **Yes** |
| `400` + `invalid_request` | The `refresh_token` field was missing | **Yes** — only a fresh sign-in can supply one |
| `401` + `invalid_client` | *Your* client id or secret is wrong | **No** — ending sessions will not fix your configuration, and users cannot sign back in either |
| `500` + `server_error` | Our database or an internal call failed | **No** — retry |
| `503` + `temporarily_unavailable` | We are briefly unable to serve (reserved; not currently emitted) | **No** — retry |
| `429` | Rate limited (plain text, not JSON) | **No** — back off and retry |
| Any other `5xx` | Our failure, or something in front of us | **No** — retry |
| Unparseable body | A proxy or gateway answered, not us | **No** — it is not a statement about the grant |
| Network error / timeout | Never reached us | **No** — a plane-mode launch must not log anyone out |

**If you use authlib (Python):** `parse_response_token` calls `raise_for_status()`
for any status at or above 500 *before* parsing the body, so you get an
`httpx.HTTPStatusError` with no `error` code rather than an `OAuthError`. Read
`exc.response.text` if you need the code, and treat the raised status as
retryable.

A useful default: **a `5xx` is always retryable**, and below that the body's
`error` code decides. `server_error` was once returned as `400`, so older clients that branched on the
status alone signed users out on transient database failures — it now carries
`500` precisely so a status check is right by default.

### Back off between retries

Keeping the session alive means retries are no longer stopped by a logout, so
bound them yourself: a few seconds of backoff after a failure, and a timeout on
the refresh request. `/oauth/token` shares a per-IP limit (300 requests/minute by
default) with the JWKS and the two metadata documents; the login, consent and
registration forms and every other route share a separate, much smaller one (20
requests/minute). The IP is taken from `CF-Connecting-IP` where present and
the socket address otherwise — so a **server-side** client calling us from inside
the cluster shares one bucket across all of its users, and an unbounded retry
loop there can still exhaust it for every one of them.

## Step 4: Store Users in Your Application

Your app should maintain its own users table that references the IdP user.

### Recommended Schema

```sql
CREATE TABLE users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    -- Link to IdP (use the 'sub' claim from the token)
    idp_user_id UUID NOT NULL UNIQUE,

    -- Cached profile info (for display purposes)
    -- Treat as potentially stale; update on each login
    email TEXT,
    username TEXT,

    -- App-specific authorization
    role TEXT NOT NULL DEFAULT 'viewer',  -- e.g., 'viewer', 'editor', 'admin'

    -- Timestamps
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_users_idp_user_id ON users(idp_user_id);
```

### Why This Structure?

- **`idp_user_id`**: The `sub` from the JWT. This is your foreign key to the IdP. Never changes.
- **`email` / `username`**: Cached for display. Update these on each login in case they changed.
- **`role`**: Your app's authorization. The IdP doesn't know or care about this.

## Step 5: Handle User Login in Your App

When a user completes the OAuth flow:

```python
# Pseudocode - adapt to your language/framework

def handle_oauth_callback(authorization_code):
    # 1. Exchange code for tokens
    tokens = exchange_code_for_tokens(authorization_code)

    # 2. Decode the access token (or call /oauth/userinfo)
    claims = decode_jwt(tokens.access_token)

    # 3. Look up or create user in your database
    user = db.query("SELECT * FROM users WHERE idp_user_id = ?", claims.sub)

    if user is None:
        # First login - create user record
        user = db.insert("INSERT INTO users (idp_user_id, email, username, role) VALUES (?, ?, ?, 'viewer')",
                         claims.sub, claims.email, claims.username)
    else:
        # Returning user - update cached profile info
        db.update("UPDATE users SET email = ?, username = ?, updated_at = now() WHERE id = ?",
                  claims.email, claims.username, user.id)

    # 4. Create session for user
    create_session(user)
```

## Step 6: Implement Authorization (Roles/Permissions)

Authorization is your app's responsibility. Common patterns:

### Simple Role Check

```python
def require_admin(user):
    if user.role != 'admin':
        raise ForbiddenError("Admin access required")

@app.route("/admin/settings")
def admin_settings():
    require_admin(current_user)
    # ... admin-only logic
```

### Role Hierarchy

```python
ROLE_LEVELS = {'viewer': 1, 'editor': 2, 'admin': 3}

def require_role(user, minimum_role):
    if ROLE_LEVELS.get(user.role, 0) < ROLE_LEVELS[minimum_role]:
        raise ForbiddenError(f"{minimum_role} access required")
```

## Step 7: Bootstrap Your First Admin

The first admin must be set manually. Choose one of these approaches:

### Option A: Environment Variable

```python
# On login, check if user should be auto-promoted
INITIAL_ADMIN_EMAILS = os.getenv("INITIAL_ADMIN_EMAILS", "").split(",")

def maybe_promote_initial_admin(user):
    if user.email in INITIAL_ADMIN_EMAILS and user.role == 'viewer':
        user.role = 'admin'
        db.save(user)
```

### Option B: Database Seed/Migration

```sql
-- Run after your first admin has logged in once
UPDATE users SET role = 'admin' WHERE email = 'founder@example.com';
```

### Option C: First User Becomes Admin

```python
def create_user(idp_user_id, email, username):
    user_count = db.query("SELECT COUNT(*) FROM users")[0]
    role = 'admin' if user_count == 0 else 'viewer'
    return db.insert("INSERT INTO users (..., role) VALUES (..., ?)", role)
```

## Step 8: Build an Admin UI (Optional)

Once you have one admin, let them manage others through your app:

```
/admin/users           - List all users with their roles
/admin/users/:id/edit  - Change a user's role
```

This is just a simple CRUD interface that updates the `role` column.

## Complete Integration Checklist

- [ ] Register your app as an OAuth client
- [ ] Implement OAuth flow with PKCE
- [ ] Create a `users` table with `idp_user_id` and `role` columns
- [ ] On login: look up user by `sub`, create if new, update cached profile
- [ ] Add role checks to protected routes/actions
- [ ] Bootstrap your first admin via env var, seed, or first-user logic
- [ ] (Optional) Build admin UI for managing user roles

## Service-to-Service Authentication (Client Credentials)

For server-side operations like user migration or automated tasks, use the OAuth2 client credentials grant. This allows your service to authenticate as itself (not on behalf of a user).

### Prerequisites

1. Register a **confidential** client with the required admin scopes:

```shell
./identity-cli client create \
  --name "Migration Service" \
  --redirect-uris "https://myapp.com/oauth/callback" \
  --scopes "admin:users:write,admin:users:read" \
  --confidential
```

2. Save both the `client_id` and `client_secret`.

Leave out `--default-resource`: the admin API accepts only tokens whose `aud`
is identity's own issuer, which is what a client with no default resource
gets. A token minted for another resource is refused (`401 invalid_token`)
even if it carries an admin scope.

### Getting a Service Token

```bash
curl -X POST https://identity.example.com/oauth/token \
  -d "grant_type=client_credentials" \
  -d "client_id=YOUR_CLIENT_ID" \
  -d "client_secret=YOUR_CLIENT_SECRET" \
  -d "scope=admin:users:write"
```

Response:
```json
{
  "access_token": "eyJhbGciOiJFUzI1NiIs...",
  "token_type": "Bearer",
  "expires_in": 900
}
```

**Note:** Client credentials tokens:
- Expire in 15 minutes (shorter than user tokens)
- Do not include a refresh token (per OAuth2 spec)
- Have `client_id` as the `sub` claim (not a user ID), and as the `client_id` claim
- Are typed `at+jwt`, with `aud` a one-element array, like user access tokens

### Admin API: Create Users

Use this to migrate existing users from a legacy system:

```bash
curl -X POST https://identity.example.com/admin/users \
  -H "Authorization: Bearer YOUR_ACCESS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "username": "alice",
    "email": "alice@example.com",
    "password": "SecurePassword123!"
  }'
```

Response (201 Created):
```json
{
  "id": "550e8400-e29b-41d4-a716-446655440000",
  "username": "alice",
  "email": "alice@example.com",
  "is_active": true,
  "email_verified": false,
  "created_at": "2024-01-15T10:30:00Z"
}
```

Error responses:
- `400 Bad Request` - Invalid input (weak password, invalid email format, etc.)
- `401 Unauthorized` - Missing or invalid token, or a token not issued for identity itself (`aud` is not the issuer)
- `403 Forbidden` - Token lacks `admin:users:write` scope
- `409 Conflict` - Username or email already exists

### User Migration Example

```python
import requests

class IdentityClient:
    def __init__(self, base_url, client_id, client_secret):
        self.base_url = base_url
        self.client_id = client_id
        self.client_secret = client_secret
        self.token = None

    def get_token(self):
        resp = requests.post(f"{self.base_url}/oauth/token", data={
            "grant_type": "client_credentials",
            "client_id": self.client_id,
            "client_secret": self.client_secret,
            "scope": "admin:users:write"
        })
        resp.raise_for_status()
        self.token = resp.json()["access_token"]

    def create_user(self, username, email, password):
        if not self.token:
            self.get_token()

        resp = requests.post(
            f"{self.base_url}/admin/users",
            headers={"Authorization": f"Bearer {self.token}"},
            json={"username": username, "email": email, "password": password}
        )

        if resp.status_code == 401:
            # Token expired, refresh and retry
            self.get_token()
            resp = requests.post(
                f"{self.base_url}/admin/users",
                headers={"Authorization": f"Bearer {self.token}"},
                json={"username": username, "email": email, "password": password}
            )

        return resp.json(), resp.status_code

# Usage
idp = IdentityClient("https://identity.example.com", "client_id", "client_secret")

for legacy_user in legacy_users:
    result, status = idp.create_user(
        legacy_user.username,
        legacy_user.email,
        legacy_user.password  # Or generate a temp password and force reset
    )
    if status == 201:
        print(f"Migrated {legacy_user.username}")
    elif status == 409:
        print(f"User {legacy_user.username} already exists")
    else:
        print(f"Failed to migrate {legacy_user.username}: {result}")
```

## Letting Users Delete Their Identity Account

Users can delete their identity account themselves at `/oauth/delete-account`
(also linked from Account Settings). It asks for the password, then
deactivates the account at once (every token revoked, every session ended)
and erases it 30 days later; signing in and reactivating before then cancels
the deletion. Erasure cascades through identity's own tables only. **Your
app's data about the user is yours to delete**, so delete it first, in your
own account-deletion flow.

To send the user there from your app and get them back, add your `client_id`
and one of your registered `redirect_uri`s (exact match, as registered):

```
/oauth/delete-account?client_id=<id>&redirect_uri=<registered redirect URI>
```

After deletion identity redirects to that URI with `account_deleted=true`
(a native app opening the page in `ASWebAuthenticationSession` sees the sheet
close with that callback). An unknown client or unregistered URI is ignored
and the user sees identity's "Account Deleted" page instead.

## FAQ

### Should I store the access token?

Only if you need to make API calls on behalf of the user. For simple authentication, you can discard it after extracting the claims and creating a session.

### What if a user's email changes?

That's why you use `sub` (the UUID) as your reference, not email. Update the cached email on each login, but your foreign key relationship remains stable.

### Can I have different roles in different apps?

Yes. Each app has its own `users` table with its own `role` column. User "alice" might be an admin in App A and a viewer in App B.

### How do I revoke access?

In your app, you can:
1. Set the user's role to something like `'disabled'`
2. Delete their row from your users table
3. Invalidate their session

The user can still authenticate with the IdP, but your app will deny them access.
