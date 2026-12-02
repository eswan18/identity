//go:build integration

package migrations

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/golang-migrate/migrate/v4"
	_ "github.com/golang-migrate/migrate/v4/source/file"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
)

// TestUpAgainstPostgresBindEmailTokens covers migration 000019: email tokens
// gain an address column; outstanding verification links (issued without an
// address, so unbindable) are deleted while password-reset tokens survive;
// down drops the column; up again works. (Named under TestUpAgainstPostgres
// so CI's integration -run pattern picks it up.)
func TestUpAgainstPostgresBindEmailTokens(t *testing.T) {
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
	hasColumn := func() bool {
		return count(`SELECT count(*) FROM information_schema.columns
		              WHERE table_name = 'auth_email_tokens' AND column_name = 'email'`) == 1
	}

	require.NoError(t, m.Migrate(18))
	var userID string
	require.NoError(t, conn.QueryRowContext(ctx, `
		INSERT INTO auth_users (username, email, password_hash)
		VALUES ('alice', 'alice@example.com', 'x') RETURNING id`).Scan(&userID))
	mustExec(`INSERT INTO auth_email_tokens (user_id, token_hash, token_type, expires_at)
	          VALUES ($1, 'v-hash', 'verification', now() + interval '1 day'),
	                 ($1, 'r-hash', 'password_reset', now() + interval '1 hour')`, userID)

	require.NoError(t, m.Migrate(19))
	require.True(t, hasColumn())
	require.Equal(t, 0, count(`SELECT count(*) FROM auth_email_tokens WHERE token_type = 'verification'`))
	require.Equal(t, 1, count(`SELECT count(*) FROM auth_email_tokens WHERE token_type = 'password_reset' AND email IS NULL`))
	mustExec(`INSERT INTO auth_email_tokens (user_id, token_hash, token_type, expires_at, email)
	          VALUES ($1, 'v2-hash', 'verification', now() + interval '1 day', 'Alice@Example.com')`, userID)
	// citext: the recorded address matches the account's regardless of case.
	require.Equal(t, 1, count(`SELECT count(*) FROM auth_email_tokens t JOIN auth_users u ON u.id = t.user_id
	                           WHERE t.token_hash = 'v2-hash' AND t.email = u.email`))

	require.NoError(t, m.Migrate(18))
	require.False(t, hasColumn())
	require.Equal(t, 2, count(`SELECT count(*) FROM auth_email_tokens`))

	require.NoError(t, m.Migrate(19))
	require.True(t, hasColumn())
	require.Equal(t, 1, count(`SELECT count(*) FROM auth_email_tokens`))
}
