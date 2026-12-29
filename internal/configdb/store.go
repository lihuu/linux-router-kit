package configdb

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// Store owns the SQLite connection pool and transactional configuration access.
type Store struct {
	path          string
	readOnly      bool
	schemaVersion int
	db            *sql.DB
	candidate     *sql.Tx
}

// Open opens or initializes a router configuration SQLite database.
// Every connection in the pool enables PRAGMA foreign_keys=1 and busy_timeout.
func Open(path string, opts OpenOptions) (*Store, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("configdb: empty database path")
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	dir := filepath.Dir(absPath)
	if opts.ReadOnly || opts.SkipCreate {
		if _, err := os.Stat(absPath); err != nil {
			return nil, err
		}
	} else {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return nil, err
		}
		_ = os.Chmod(dir, 0700)
	}

	q := url.Values{}
	q.Add("_pragma", "foreign_keys(1)")
	q.Add("_pragma", "busy_timeout(5000)")
	if opts.ReadOnly {
		q.Add("mode", "ro")
		q.Add("_pragma", "query_only(1)")
	} else {
		q.Add("_pragma", "journal_mode(WAL)")
		q.Add("_pragma", "synchronous(NORMAL)")
	}
	dsn := "file:" + absPath + "?" + q.Encode()

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	if opts.ReadOnly {
		db.SetMaxOpenConns(4)
	} else {
		// SQLite allows one writer at a time; bounded pool keeps WAL readers fast
		// while serializing writes cleanly with busy_timeout.
		db.SetMaxOpenConns(4)
	}
	db.SetMaxIdleConns(2)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}

	var fk int
	if err := db.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&fk); err != nil || fk != 1 {
		_ = db.Close()
		return nil, fmt.Errorf("configdb: failed to enable foreign_keys (got %d, err=%v)", fk, err)
	}

	st := &Store{path: absPath, readOnly: opts.ReadOnly, db: db}
	if err := st.checkAndMigrate(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}

	if !opts.ReadOnly {
		_ = os.Chmod(absPath, 0600)
	}
	return st, nil
}

// Path returns the absolute database path.
func (s *Store) Path() string { return s.path }

// Close closes the underlying SQLite database handle.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// CheckpointAndClose flushes WAL into the main DB file before closing, suitable
// for publishing a candidate database file atomically on the same filesystem.
func (s *Store) CheckpointAndClose(ctx context.Context) error {
	if s == nil || s.db == nil {
		return nil
	}
	var err error
	if !s.readOnly {
		_, err = s.db.ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)")
	}
	closeErr := s.db.Close()
	if err != nil {
		return errors.Join(err, closeErr)
	}
	return closeErr
}

func (s *Store) checkAndMigrate(ctx context.Context) error {
	// Check if schema_migrations already exists.
	var tableName string
	err := s.db.QueryRowContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND name='schema_migrations'`).Scan(&tableName)
	current := 0
	if err == nil {
		var maxVer sql.NullInt64
		if err := s.db.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&maxVer); err != nil {
			return err
		}
		if maxVer.Valid {
			current = int(maxVer.Int64)
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return err
	}

	if current > CurrentSchemaVersion {
		return fmt.Errorf("%w: db=%d supported=%d", ErrSchemaTooNew, current, CurrentSchemaVersion)
	}
	if s.readOnly {
		if current == 0 {
			return errors.New("configdb: uninitialized database cannot be opened read-only")
		}
		s.schemaVersion = current
		return nil
	}

	now := time.Now().UTC().Format(time.RFC3339Nano)
	for _, m := range schemaMigrations {
		if m.version <= current {
			continue
		}
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, m.sql); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("configdb migration v%d: %w", m.version, err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations(version, applied_at, description) VALUES (?, ?, ?)`, m.version, now, m.description); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("configdb record migration v%d: %w", m.version, err)
		}
		if err := tx.Commit(); err != nil {
			return err
		}
		current = m.version
	}
	s.schemaVersion = current

	// Ensure singleton rows exist.
	return s.ensureSingletons(ctx, now)
}

func (s *Store) ensureSingletons(ctx context.Context, now string) error {
	stmts := []struct {
		query string
		args  []any
	}{
		{`INSERT OR IGNORE INTO config_meta(id, current_revision, active_mode, updated_at) VALUES (1, 1, 'uninitialized', ?)`, []any{now}},
		{`INSERT OR IGNORE INTO network_config(id) VALUES (1)`, nil},
		{`INSERT OR IGNORE INTO tailscale_config(id) VALUES (1)`, nil},
		{`INSERT OR IGNORE INTO dns_config(id) VALUES (1)`, nil},
		{`INSERT OR IGNORE INTO dae_config(id) VALUES (1)`, nil},
		{`INSERT OR IGNORE INTO mitm_config(id) VALUES (1)`, nil},
		{`INSERT OR IGNORE INTO activation_state(id, stage, updated_at) VALUES (1, 'idle', ?)`, []any{now}},
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	for _, st := range stmts {
		if _, err := tx.ExecContext(ctx, st.query, st.args...); err != nil {
			_ = tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

// IntegrityCheck runs SQLite PRAGMA integrity_check.
func (s *Store) IntegrityCheck(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx, "PRAGMA integrity_check")
	if err != nil {
		return err
	}
	defer rows.Close()
	var issues []string
	for rows.Next() {
		var msg string
		if err := rows.Scan(&msg); err != nil {
			return err
		}
		if msg != "ok" {
			issues = append(issues, msg)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(issues) > 0 {
		return fmt.Errorf("sqlite integrity_check failed: %s", strings.Join(issues, "; "))
	}
	return nil
}

// ForeignKeyCheck runs SQLite PRAGMA foreign_key_check and fails on any violation.
func (s *Store) ForeignKeyCheck(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx, "PRAGMA foreign_key_check")
	if err != nil {
		return err
	}
	defer rows.Close()
	var violations []string
	for rows.Next() {
		var table, parent string
		var rowid, fkid sql.NullInt64
		if err := rows.Scan(&table, &rowid, &parent, &fkid); err != nil {
			return err
		}
		violations = append(violations, fmt.Sprintf("%s(rowid=%d)->%s", table, rowid.Int64, parent))
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(violations) > 0 {
		return fmt.Errorf("sqlite foreign_key_check failed: %s", strings.Join(violations, "; "))
	}
	return nil
}

// Backup writes a consistent online snapshot using SQLite VACUUM INTO and sets 0600 permissions.
func (s *Store) Backup(ctx context.Context, dstPath string) error {
	absDst, err := filepath.Abs(dstPath)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(absDst), 0700); err != nil {
		return err
	}
	tmpDst := absDst + ".tmp." + fmt.Sprint(time.Now().UnixNano())
	_ = os.Remove(tmpDst)
	if _, err := s.db.ExecContext(ctx, "VACUUM INTO ?", tmpDst); err != nil {
		_ = os.Remove(tmpDst)
		return fmt.Errorf("configdb backup: %w", err)
	}
	if err := os.Chmod(tmpDst, 0600); err != nil {
		_ = os.Remove(tmpDst)
		return err
	}
	if err := os.Rename(tmpDst, absDst); err != nil {
		_ = os.Remove(tmpDst)
		return err
	}
	return nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func intToBool(v int) bool { return v != 0 }

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "[]"
	}
	return string(b)
}

func parseJSONStringSlice(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return []string{}, nil
	}
	var out []string
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, err
	}
	if out == nil {
		out = []string{}
	}
	return out, nil
}
