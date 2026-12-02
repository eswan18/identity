//go:build integration

package migrations

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"path/filepath"
	"testing"

	"github.com/golang-migrate/migrate/v4"
	_ "github.com/golang-migrate/migrate/v4/source/file"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
)

// TestUpAgainstPostgresHashBearerSecrets covers migration 000018: existing
// session IDs, authorization codes, refresh tokens and MFA-pending IDs are
// replaced by their SHA-256 hex (matching Go's sha256 + hex, so presenting
// the original value still finds the row); NULL refresh tokens stay NULL;
// down clears them all (a second up must not hash a hash); up again works.
// (Named under TestUpAgainstPostgres so CI's integration -run pattern picks
// it up.)
func TestUpAgainstPostgresHashBearerSecrets(t *testing.T) {
	ctx := context.Background()

	pg, err := postgres.Run(ctx, "postgres:17",
		postgres.WithDatabase("identity"),
		postgres.WithUsername("postgres"),
		postgres.WithPassword("postgres"),
		postgres.BasicWaitStrategies(),
		postgres.WithSQLDriver("pgx"),
	)
	require.NoError(t, err)
	t.Cleanup(func() { _ = pg.Terminate(context.Background()) })
	dbURL, err := pg.ConnectionString(ctx, "sslmode=disable")
	require.NoError(t, err)
	conn, err := sql.Open("pgx", dbURL)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	dir, err := filepath.Abs(".")
	require.NoError(t, err)
	m, err := migrate.New("file://"+dir, dbURL)
	require.NoError(t, err)
	t.Cleanup(func() { m.Close() })

	mustExec := func(query string, args ...any) {
		t.Helper()
		_, err := conn.ExecContext(ctx, query, args...)
		require.NoError(t, err, query)
	}
	count := func(query string, args ...any) int {
		t.Helper()
		var n int
		require.NoError(t, conn.QueryRowContext(ctx, query, args...).Scan(&n), query)
		return n
	}
	hexSHA256 := func(v string) string {
		sum := sha256.Sum256([]byte(v))
		return hex.EncodeToString(sum[:])
	}

	const (
		sessionID = "raw-session-id-AbC_-123"
		code      = "raw-authorization-code-xyz"
		refresh   = "raw-refresh-token-789"
		pendingID = "raw-mfa-pending-id-456"
	)

	require.NoError(t, m.Migrate(17))
	var userID, clientID string
	require.NoError(t, conn.QueryRowContext(ctx, `
		INSERT INTO auth_users (username, email, password_hash)
		VALUES ('alice', 'alice@example.com', 'x') RETURNING id`).Scan(&userID))
	require.NoError(t, conn.QueryRowContext(ctx, `
		INSERT INTO oauth_clients (client_id, name, redirect_uris, allowed_scopes, is_confidential)
		VALUES ('app', 'App', '{https://app.example/cb}', '{openid}', false) RETURNING id`).Scan(&clientID))
	insertAll := func() {
		mustExec(`INSERT INTO auth_sessions (id, user_id, expires_at) VALUES ($1, $2, now() + interval '1 day')`, sessionID, userID)
		mustExec(`INSERT INTO oauth_authorization_codes (code, user_id, client_id, redirect_uri, scope, expires_at)
		          VALUES ($1, $2, $3, 'https://app.example/cb', '{openid}', now() + interval '10 minutes')`, code, userID, clientID)
		mustExec(`INSERT INTO oauth_tokens (access_token, refresh_token, user_id, client_id, scope, expires_at)
		          VALUES ('jti-1', $1, $2, $3, '{openid}', now() + interval '1 hour')`, refresh, userID, clientID)
		mustExec(`INSERT INTO oauth_tokens (access_token, refresh_token, user_id, client_id, scope, expires_at)
		          VALUES ('jti-2', NULL, NULL, $1, '{}', now() + interval '1 hour')`, clientID)
		mustExec(`INSERT INTO auth_mfa_pending (id, user_id, expires_at) VALUES ($1, $2, now() + interval '5 minutes')`, pendingID, userID)
	}
	insertAll()

	require.NoError(t, m.Migrate(18))
	require.Equal(t, 1, count(`SELECT count(*) FROM auth_sessions WHERE id = $1`, hexSHA256(sessionID)))
	require.Equal(t, 1, count(`SELECT count(*) FROM oauth_authorization_codes WHERE code = $1`, hexSHA256(code)))
	require.Equal(t, 1, count(`SELECT count(*) FROM oauth_tokens WHERE refresh_token = $1`, hexSHA256(refresh)))
	require.Equal(t, 1, count(`SELECT count(*) FROM oauth_tokens WHERE access_token = 'jti-2' AND refresh_token IS NULL`))
	require.Equal(t, 1, count(`SELECT count(*) FROM auth_mfa_pending WHERE id = $1`, hexSHA256(pendingID)))
	// bearer_hash agrees with Go, so the queries find rows by the raw value.
	require.Equal(t, 1, count(`SELECT count(*) FROM auth_sessions WHERE id = bearer_hash($1)`, sessionID))
	require.Equal(t, 0, count(`SELECT count(*) FROM auth_sessions WHERE id = $1`, sessionID))
	// Access-token JTIs are not secrets on their own and are left alone.
	require.Equal(t, 1, count(`SELECT count(*) FROM oauth_tokens WHERE access_token = 'jti-1'`))

	require.NoError(t, m.Migrate(17))
	require.Equal(t, 0, count(`SELECT count(*) FROM auth_sessions`))
	require.Equal(t, 0, count(`SELECT count(*) FROM oauth_authorization_codes`))
	require.Equal(t, 0, count(`SELECT count(*) FROM auth_mfa_pending`))
	require.Equal(t, 0, count(`SELECT count(*) FROM oauth_tokens WHERE refresh_token IS NOT NULL`))
	require.Equal(t, 1, count(`SELECT count(*) FROM oauth_tokens WHERE access_token = 'jti-1' AND revoked_at IS NOT NULL`))
	require.Equal(t, 0, count(`SELECT count(*) FROM pg_proc WHERE proname = 'bearer_hash'`))

	mustExec(`DELETE FROM oauth_tokens`)
	insertAll()
	require.NoError(t, m.Migrate(18))
	require.Equal(t, 1, count(`SELECT count(*) FROM auth_sessions WHERE id = $1`, hexSHA256(sessionID)))
	require.Equal(t, 1, count(`SELECT count(*) FROM oauth_tokens WHERE refresh_token = $1`, hexSHA256(refresh)))
}
