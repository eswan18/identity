# Identity Provider

OAuth 2.0 / OpenID Connect identity provider built with Go and PostgreSQL.

## Features

- OAuth 2.0 Authorization Code flow with PKCE
- OpenID Connect UserInfo endpoint
- User registration and authentication
- **Two-factor authentication (TOTP)** — optional MFA via authenticator apps
- Client management via CLI
- Session management with secure cookies
- Token refresh and revocation

## Documentation

- **[Client Integration Guide](docs/client-integration.md)** — How to integrate your application with this IdP, including user storage, roles, and permissions

## Prerequisites

This project requires a few CLI tools:
```shell
# swaggo/swag for generating openapi docs
go install github.com/swaggo/swag/cmd/swag@latest
# sqlc-dev/sqlc for generating type-safe database code
go install github.com/sqlc-dev/sqlc/cmd/sqlc@v1.31.1  # or just use `make sqlc`, which pins this
# golang-migrate/migrate for migrations
go install -tags 'postgres' github.com/golang-migrate/migrate/v4/cmd/migrate@latest
# a-h/templ for the server-rendered HTML pages (pkg/views/*.templ)
go install github.com/a-h/templ/cmd/templ@latest
```

### Templates (templ)

The browser-facing pages are [templ](https://templ.guide) components in `pkg/views/*.templ`.
templ compiles each `.templ` into a committed `*_templ.go` file (so `go build`/CI
don't need the `templ` binary). **After editing any `.templ` file, run `make templ`
(or `templ generate`) and commit the regenerated `*_templ.go`** — CI fails if the
committed output is stale. `make build`/`make run` regenerate automatically.

### Tailwind CSS

The project uses Tailwind CSS v4 for styling. This requires Node.js (v18+):

```shell
npm install  # install Tailwind dependencies
```

The CSS is built automatically when you run `make build` or `make run`. For development with live reload:
```shell
make css-watch  # in a separate terminal
```

## Environment Variables

Create a `.env` file (or `.env.dev` for development) in the project root:

```env
# Database connection (required)
DATABASE_URL=postgresql://user:password@localhost:5432/identity?sslmode=disable

# HTTP server address (optional, defaults shown)
HTTP_ADDRESS=http://localhost:8080  # dev
# HTTP_ADDRESS=https://identity.example.com  # production

# Session configuration (optional)
SESSION_SECRET=your-random-secret-key-at-least-32-chars

# Per-IP requests/minute for the metadata documents, JWKS and /oauth/token
# (optional, default 300). Every other route stays at 20/minute.
PROTOCOL_RATE_LIMIT_PER_MINUTE=300

# Hosts whose Client ID Metadata Documents are accepted, comma-separated
# (optional; empty disables CIMD). See docs/client-integration.md.
CIMD_ALLOWED_HOSTS=claude.ai,chatgpt.com
```

## Setup

1. Set DATABASE_URL to a non-prod database in `.env.dev`(I usually copy the connection string for the dev branch of the main db in Neon, but you could also spin up local postgres).

2. **Run database migrations:**
   ```shell
   DATABASE_URL="..." make migrate-up
   ```

3. **Build the server and CLI:**
   ```shell
   make build
   ```

4. **Start the server:**
   ```shell
   ENV=dev ./identity
   ```

   The server will be available at `http://localhost:8080`.

## User Management

### Creating Users

Users can register via the web UI:
```
http://localhost:8080/oauth/register
```

Or create users programmatically using the database directly.

### User Login

Login page (standalone or via OAuth flow):
```
http://localhost:8080/login
```

### Two-Factor Authentication (MFA)

Users can enable TOTP-based two-factor authentication from their account settings:
```
http://localhost:8080/oauth/account-settings
```

When MFA is enabled:
1. User enters username/password as normal
2. User is redirected to MFA verification page
3. User enters 6-digit code from their authenticator app (Google Authenticator, Authy, etc.)
4. On success, the OAuth flow continues as normal

MFA is off by default. Users can enable/disable it themselves via account settings.
Both need the current password as well as a code.

### What a credential change ends

| Change | Sessions and MFA login challenges | Unexchanged codes | Tokens | Reset links |
|---|---|---|---|---|
| Password change or reset | all | yes | revoked | deleted |
| Account deactivation or deletion | all | yes | revoked | deleted |
| MFA enabled | all but the session that enabled it | yes | revoked | kept |
| MFA disabled | kept | yes | kept | kept |
| Email change | kept | kept | kept | deleted |

The cleanup lives in one place, `endCredentials` in
`pkg/httpserver/credential_cleanup.go`. Every change but the two account
closures writes itself and its cleanup in one transaction, so a failed cleanup
fails the request. The closures clean up best-effort: the account is already
inactive, and the code exchange and refresh grant refuse an inactive user. The
code exchange also refuses a code created before the user's last password
change.

### Connected Apps

Users can see the apps they have given consent to, and disconnect them, at:
```
http://localhost:8080/oauth/connected-apps
```
(linked from account settings). Each app shows what it can access (resource and
scope descriptions, as on the consent screen), when it was connected, and when it
was last used (the latest token issued to it for that user). An app that still
holds a live token for the user with no consent behind it is listed too, with what
its tokens can access, so no app keeps access the user can't see and cut off.
Disconnecting deletes the user's consents for the app, so using it again asks for
consent again, revokes every live token the user holds for it
(`revoked_reason = 'user_disconnected'`), and deletes its unexchanged codes; a code
exchange that loses that race is refused (`invalid_grant`).

What disconnecting does **not** do is end access tokens already issued: they are
self-contained JWTs that resource servers (footstrike-api, for one) validate
locally, so one keeps working until it expires, at most an hour
(`accessTokenExpiresIn`) later. The app can't refresh, so it can't get new access.
The page says exactly that ("anything it already holds expires within an hour");
if the access-token lifetime changes, change that copy with it (a unit test fails
until you do).

The page is for apps the user explicitly let in. **Trusted (first-party) clients
are never listed** (see [Trusted (first-party) clients](#trusted-first-party-clients)):
they skip consent, so they have no consent rows, and the page's query ignores any
left over from before a client was trusted. Nor can they be disconnected from it.

A signed-out visit to an account page goes through login (and MFA) and back to
that page: the page travels as `return_to`, which only accepts a path on identity
itself.

## Commands

Build binary:
```shell
make build
```

Build docs:
```shell
make docs
```

Create a new migration:
```shell
# Use underscores in migration names
make migrate-new name=create_table_users
```

Run migrations:
```shell
DATABASE_URL="postgresql://..." make migrate-up
DATABASE_URL="postgresql://..." make migrate-down
```

Regenerate sqlc queries and types.
```shell
make sqlc
```

`pkg/db` is generated from `db/migrations` and `db/queries` — the migrations are
the schema, so this needs no database and no `DATABASE_URL`. The output is
committed, and CI runs `make sqlc-check` to fail if it drifts, the same way it
does for templ. The sqlc version is pinned in the Makefile, so run codegen
through `make sqlc` rather than a bare `sqlc generate`: a different version
regenerates the same code with a different banner, which CI reports as stale.

## Migrations

Migrations live in `db/migrations` as `{version}_{name}.{up,down}.sql` and are applied
with [golang-migrate](https://github.com/golang-migrate/migrate).

**The server never migrates on startup.** `db/migrations/embed.go` embeds the up
migrations so the binary knows the schema version it was built for, and startup calls
`migrations.Verify`, which refuses to start — naming the version mismatch — if the
database is not at exactly that version. A forgotten `make migrate-up` fails fast
instead of silently serving against a schema the code doesn't expect. Applying
migrations is always a deliberate, separate step:

- **By hand**, with the `migrate` CLI via the Makefile — the usual local and
  staging/prod path:
  ```shell
  DATABASE_URL="postgresql://..." make migrate-up
  ```
- **From the binary**, with the `migrate` subcommand:
  ```shell
  DATABASE_URL="postgresql://..." ./identity migrate   # `auth-service migrate` in the image
  ```
  It applies every pending up migration and exits 0; a database already at the latest
  version is a success, not an error. The migrations are embedded, so this needs no
  `.sql` files on disk and no `migrate` CLI — just the binary and a database. It reads
  `DATABASE_URL` and nothing else, so the serving config (`JWT_PRIVATE_KEY` and friends)
  is irrelevant to it.

Running the binary with **no arguments serves**, exactly as it always has. The prod and
staging Deployments (`k8s/`) run it bare and never invoke `migrate`, so a missed
migration still fails closed there.

The subcommand exists for **preview environments**. A preview gets its own Neon database
branch cut from staging's schema, so a branch that adds a migration would otherwise start
against a schema that's behind and `Verify` would (correctly) refuse to start. bifrost's
service registry runs a preview's migrations by injecting a `migrate` initContainer that
runs the same image with the same env — so `DATABASE_URL` already points at that
preview's own branch — to completion before the app container starts:

```yaml
migrate: ["/app/auth-service", "migrate"]
```

## OAuth Client Management

### Adding a New Client

1. **Build the CLI:**
   ```shell
   make build
   ```

2. **Create a public client** (for SPAs like React apps):
   ```shell
   ./identity-cli --env staging client create \
     --name "My App (Dev)" \
     --redirect-uris "http://localhost:5173/oauth/callback" \
     --scopes "openid,profile,email"
   ```

   Or **create a confidential client** (for backend services):
   ```shell
   ./identity-cli --env staging client create \
     --name "My Service" \
     --redirect-uris "https://myservice.com/callback" \
     --scopes "openid,profile,email" \
     --confidential
   ```

   Save the returned `client_id` (and `client_secret` if confidential).

### Choosing the database

Every `identity-cli` command takes `--env staging` or `--env prod`, which reads
`identity_<env>_database_url` from Secret Manager with your own gcloud login
(`gcloud auth login` first), so there is no connection string to copy. Each
command prints which database it is using before it does anything. Without
`--env`, the CLI uses `--database-url` or, as before, `DATABASE_URL` (after
loading `.env.<ENV>`). Clients and resources belong in **both** databases
(staging's is periodically replaced by a copy of prod's).

### Admin panel

```shell
./identity-cli ui                          # staging, http://127.0.0.1:8765
./identity-cli ui --env prod --port 8766   # prod, alongside it
```

`identity-cli ui` serves a local admin panel for clients and resources and
opens it in your browser. It makes the same changes, through the same code and
rules, as the `client` and `resource` commands (including every
trusted-client rule below). Every edit is shown as a before/after review
before anything is written, and if the record changes between review and
confirm (the CLI in another terminal, say), the confirm is refused and you
review again. Metadata-document (CIMD) clients are shown read-only.

It works on one database per run and puts the environment on every page (a
red **PROD** bar in prod, where deletes also ask you to type the name). It
ignores `ENV`, `.env` files and `DATABASE_URL`: only `--env` (default
staging) or an explicit `--database-url` (shown as CUSTOM) choose the
database, so a prod session can't run unlabelled. It listens on 127.0.0.1
only, and only the browser that opens the printed URL can use it: the URL's
token works once and gets that browser a session cookie, and every form
carries a CSRF token. Every page lives under a random per-run path
(`/s/<secret>/`) and the cookie is scoped to it. Browsers send cookies to every
port on a host, so without that, any other local server you visit (a dev
server, a container's published port) would be handed the session. To open
the panel in a second browser, restart it.
The identity server itself still has no endpoint that edits clients.

### Other Client Commands

- `./identity-cli client list` - List all clients
- `./identity-cli client get <client-id>` - Get client details
- `./identity-cli client update <client-id> --name "New Name"` - Update client
- `./identity-cli client delete <client-id>` - Delete client
- `./identity-cli client update <client-id> --trusted=true|false` - Mark a client
  trusted (first-party) or not; read the next section first

### Trusted (first-party) clients

Every client asks the user for consent the first time they use it, and every
client the user has consented to appears on their
[Connected Apps](#connected-apps) page, which is where they can cut it off. A
client marked **trusted** is the exception. It is for the identity operator's
*own* apps, where a consent screen would only be asking the user to approve the
operator's own service ("Footstrike would like to access your Footstrike
account").

**What trusted changes, and nothing else:**

- It **skips the consent screen**. Consent is implied; no consent row is written.
  The exception is a redirect to a **private-use URI scheme** (a native app's
  `footstrike://…`) or a loopback address: any app on the device can claim
  those, so a request naming one may come from an impersonator, and identity
  shows the consent screen for it every time rather than send a code with no
  interaction (RFC 8252 §8.6). A trusted native app therefore shows one
  approval tap per sign-in; prefer an `https` claimed (universal-link)
  redirect, which skips it. The same rule makes a *remembered* consent for any
  client apply only to `https` redirects.
- It is **not listed on Connected Apps**, and cannot be disconnected there.

Everything else is exactly as for any other client: login, MFA, redirect-URI
validation, PKCE, resource and scope checks, the deactivated-account check, and
the tokens it gets (same lifetimes, same `aud`, same refresh and revocation).

**Trust a client only if all of these hold:**

- It is an app the identity operator builds and controls: a first-party web or
  mobile app (the Footstrike dashboard and iOS app, Sensibility's web login,
  haruspex, bifrost), or the staging twin of one.
- The operator controls its code and **every** one of its redirect URIs, and
  every one is an **exact, non-loopback** URI. A trusted client skips the consent
  screen, so a signed-in user is sent to its redirect URI with a code and no
  interaction: a wildcard pattern would hand that code to whoever can deploy a
  matching host (any preview environment), and a loopback URI (`localhost`,
  `*.localhost`, `127.0.0.0/8`, `[::1]`, any scheme or port) to any program on
  the user's machine. So a staging client that needs a wildcard preview pattern,
  or a client with a local-development redirect, **stays untrusted and keeps the
  consent screen** (give local development its own untrusted client).
- Asking for consent would mean asking the user to approve the operator's own
  service.

**Never trust:**

- Any third-party app, whoever wrote it and however reputable.
- Any MCP or AI client: Claude, Claude Code, ChatGPT and the like, **even one you
  registered by hand with `identity-cli`**. These act on the user's data on
  someone else's behalf, and the consent screen and Connected Apps page are how
  the user stays in control of them.
- Any metadata-document (CIMD, `kind = 'cimd'`) or otherwise dynamically
  registered client. identity enforces this one: a `CHECK` constraint on
  `oauth_clients` makes such a row impossible, and the CLI refuses with a clear
  error.
- Any client whose redirect URIs or code you don't control.
- Any client with a wildcard or loopback redirect URI. identity enforces this
  too: `identity-cli` refuses to create such a client trusted, to trust one, or
  to add such a URI to a client already trusted; and identity mints no code for
  a trusted client at a redirect URI it did not register exactly, or at a
  loopback one, should such a row ever exist.

**The risk if misused:** a trusted client gets the user's data (whatever its
scopes and resources allow) with no consent screen, and the user can't see or
revoke it from Connected Apps. Trusting the wrong client hands it silent access
to every user who signs in through it. When in doubt, leave it untrusted: the
cost is one consent click.

**Setting it.** The default is untrusted. Only `identity-cli` sets it; no HTTP
endpoint (admin routes included) can.

```shell
# A new first-party client
./identity-cli client create --name "My Own App" \
  --redirect-uris "https://app.example.com/callback" \
  --scopes "openid,profile,email" --trusted

# An existing one (find its client_id with `client list`), and back again
./identity-cli client update <client-id> --trusted=true
./identity-cli client update <client-id> --trusted=false
```

`client list` (the `TRUSTED` column) and `client get` show the flag. Untrusting
a client makes it ask each user for consent again the next time they use it;
tokens already issued are unaffected. Trusting one hides it from Connected Apps
at once, consent rows from before included.

## OAuth Endpoints

### Authorization & Token Endpoints

- `GET /oauth/authorize` - Start OAuth authorization flow
  - Query params: `client_id`, `redirect_uri`, `state`, `scope`, `code_challenge`, `code_challenge_method`
- `POST /oauth/token` - Exchange authorization code for tokens
  - Form params: `grant_type`, `code`, `client_id`, `redirect_uri`, `code_verifier`
- `POST /oauth/token` - Refresh access token
  - Form params: `grant_type=refresh_token`, `refresh_token`, `client_id`

### User Info & Session

- `GET /oauth/userinfo` - Get user info from access token
  - Header: `Authorization: Bearer <access_token>`
  - Returns: `sub`, `username`, `email`, `email_verified`
- `GET /login` - Login page (standalone or via OAuth)
- `POST /login` - Process login credentials
- `GET /oauth/register` - User registration page
- `POST /oauth/register` - Create new user account
- `GET /oauth/success` - Post-login success page

### MFA Endpoints

- `GET /oauth/mfa` - MFA code entry page (during login, if MFA enabled)
- `POST /oauth/mfa` - Validate MFA code and complete login
- `GET /oauth/mfa-setup` - Setup MFA with QR code (from account settings)
- `POST /oauth/mfa-setup` - Enable MFA (requires password + a code from the new authenticator)
- `POST /oauth/mfa-disable` - Disable MFA (requires password + current MFA code)

### Health & Documentation

- `GET /health` - Health check endpoint
- `GET /openapi.json` - OpenAPI spec
- `GET /openapi/index.html` - Swagger UI over that spec, local development only: it is not served when `JWT_ISSUER` is https (staging and prod)

## OAuth Flow Example

For a Single Page Application (SPA) using PKCE:

1. **Generate PKCE values** in your client:
   ```javascript
   const codeVerifier = generateRandomString(32);
   const codeChallenge = await sha256(codeVerifier);
   ```

2. **Redirect to authorization endpoint:**
   ```
   http://localhost:8080/oauth/authorize?
     client_id=YOUR_CLIENT_ID&
     redirect_uri=http://localhost:5173/oauth/callback&
     response_type=code&
     state=RANDOM_STATE&
     scope=openid profile email&
     code_challenge=CODE_CHALLENGE&
     code_challenge_method=S256
   ```

3. **User logs in** and is redirected back with authorization code:
   ```
   http://localhost:5173/oauth/callback?
     code=AUTHORIZATION_CODE&
     state=RANDOM_STATE&
     iss=http://localhost:8080
   ```
   Every redirect back to the client, success or error, carries `iss`
   (RFC 9207).

4. **Exchange code for tokens:**
   ```http
   POST /oauth/token
   Content-Type: application/x-www-form-urlencoded

   grant_type=authorization_code&
   code=AUTHORIZATION_CODE&
   client_id=YOUR_CLIENT_ID&
   redirect_uri=http://localhost:5173/oauth/callback&
   code_verifier=CODE_VERIFIER
   ```

5. **Receive tokens:**
   ```json
   {
     "access_token": "...",
     "refresh_token": "...",
     "expires_in": 3600,
     "token_type": "Bearer",
     "scope": ["openid", "profile", "email"]
   }
   ```

6. **Use access token** to call protected APIs:
   ```http
   GET /oauth/userinfo
   Authorization: Bearer ACCESS_TOKEN
   ```

## Development

Start the server in development mode:
```shell
ENV=dev make run
```

Watch logs for debugging:
```shell
ENV=dev LOG_LEVEL=debug ./identity
```
