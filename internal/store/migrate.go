// Package store contains database migrations and the content-addressed blob
// store shared by templates and snapshots.
package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// OpenSQL opens a database/sql *sql.DB backed by pgx stdlib (for goose and
// callers that prefer database/sql).
func OpenSQL(dsn string) (*sql.DB, error) {
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, err
	}
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

// MigrateUp applies all embedded migrations (goose).
func MigrateUp(ctx context.Context, dsn string) error {
	db, err := OpenSQL(dsn)
	if err != nil {
		return fmt.Errorf("store: open database: %w", err)
	}
	defer db.Close()
	sub, err := fs.Sub(migrationsFS, "migrations")
	if err != nil {
		return err
	}
	provider, err := goose.NewProvider(goose.DialectPostgres, db, sub)
	if err != nil {
		return fmt.Errorf("store: goose provider: %w", err)
	}
	if _, err := provider.Up(ctx); err != nil {
		return fmt.Errorf("store: migrate up: %w", err)
	}
	return nil
}

// MigrateDown rolls back the latest migration (or all when all=true).
func MigrateDown(ctx context.Context, dsn string, all bool) error {
	db, err := OpenSQL(dsn)
	if err != nil {
		return fmt.Errorf("store: open database: %w", err)
	}
	defer db.Close()
	sub, err := fs.Sub(migrationsFS, "migrations")
	if err != nil {
		return err
	}
	provider, err := goose.NewProvider(goose.DialectPostgres, db, sub)
	if err != nil {
		return fmt.Errorf("store: goose provider: %w", err)
	}
	var res []*goose.MigrationResult
	if all {
		res, err = provider.DownTo(ctx, 0)
	} else {
		var r *goose.MigrationResult
		r, err = provider.Down(ctx)
		if r != nil {
			res = []*goose.MigrationResult{r}
		}
	}
	if err != nil && !errors.Is(err, goose.ErrNoNextVersion) && !errors.Is(err, goose.ErrNoCurrentVersion) {
		return fmt.Errorf("store: migrate down: %w", err)
	}
	_ = res
	return nil
}
