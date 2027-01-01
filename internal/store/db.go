package store

import (
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	_ "github.com/mattn/go-sqlite3"

	"github.com/comma-compliance/arc-relay/internal/safego"
)

type DB struct {
	*sql.DB
	path     string
	stopOnce sync.Once
	stopCh   chan struct{}
}

// makePrivate limits a database file to the user that runs the relay, and
// creates it if create is set. SQLite gives the files next to it (-wal, -shm)
// the same mode. Without this the mode depends on the umask, and the file holds
// password hashes and everything that was logged.
func makePrivate(path string, create bool) {
	if path == "" || strings.HasPrefix(path, ":memory:") || strings.HasPrefix(path, "file:") {
		return
	}
	if create {
		if f, err := os.OpenFile(filepath.Clean(path), os.O_CREATE|os.O_RDWR, 0600); err == nil { // #nosec G304 - path is the configured database
			_ = f.Close()
		}
	}
	if err := os.Chmod(path, 0600); err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.Warn("cannot limit access to a database file", "path", path, "err", err)
	}
}

// backupPaths returns the paths of the temporary, the current and the previous
// backup.
func (db *DB) backupPaths() (tmp, cur, prev string) {
	ext := filepath.Ext(db.path)
	stem := strings.TrimSuffix(db.path, ext)
	return stem + ".backup.tmp" + ext, stem + ".backup" + ext, stem + ".backup.prev" + ext
}

func Open(path string, migrationsFS fs.FS) (*DB, error) {
	makePrivate(path, true)
	makePrivate(path+"-wal", false)
	makePrivate(path+"-shm", false)

	dsn := fmt.Sprintf("%s?_journal_mode=WAL&_foreign_keys=ON&_busy_timeout=5000&_synchronous=NORMAL", path)
	sqlDB, err := sql.Open("sqlite3", dsn)
	if err != nil {
		return nil, fmt.Errorf("opening database: %w", err)
	}

	if err := sqlDB.Ping(); err != nil {
		_ = sqlDB.Close()
		return nil, fmt.Errorf("pinging database: %w", err)
	}

	// Refuse to start on a corrupt database - continuing writes makes recovery harder.
	var result string
	if err := sqlDB.QueryRow("PRAGMA integrity_check").Scan(&result); err != nil {
		_ = sqlDB.Close()
		return nil, fmt.Errorf("database integrity check: %w", err)
	} else if result != "ok" {
		_ = sqlDB.Close()
		return nil, fmt.Errorf("database integrity check failed: %s (recover with: sqlite3 db '.recover' | sqlite3 new.db)", result)
	}

	db := &DB{DB: sqlDB, path: path, stopCh: make(chan struct{})}
	if err := db.migrate(migrationsFS); err != nil {
		_ = sqlDB.Close()
		return nil, fmt.Errorf("running migrations: %w", err)
	}
	if tmp, cur, prev := db.backupPaths(); path != "" {
		makePrivate(tmp, false) // left by an interrupted backup
		makePrivate(cur, false)
		makePrivate(prev, false)
	}

	return db, nil
}

// StartBackup runs periodic backups using VACUUM INTO, keeping the two most
// recent copies alongside the live database. Safe to call once; a no-op if
// the path is empty (e.g. in-memory databases).
func (db *DB) StartBackup(interval time.Duration) {
	if db.path == "" || db.path == ":memory:" {
		return
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				safego.Run("db backup", db.runBackup)
			case <-db.stopCh:
				return
			}
		}
	}()
}

// StopBackup stops the periodic backup goroutine.
func (db *DB) StopBackup() {
	db.stopOnce.Do(func() { close(db.stopCh) })
}

// Close checkpoints the WAL and then closes the database.
func (db *DB) Close() error {
	if _, err := db.Exec("PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
		slog.Warn("wal checkpoint error", "err", err)
	}
	return db.DB.Close()
}

func (db *DB) runBackup() {
	tmp, cur, prev := db.backupPaths()

	// Remove stale temp file from a previous interrupted backup, since VACUUM INTO
	// requires the destination not to exist or to be empty.
	_ = os.Remove(tmp)

	// VACUUM INTO accepts an empty file, so create it with the right mode first.
	makePrivate(tmp, true)

	// Write to temp file first so a failed backup doesn't discard the previous good copy.
	escaped := strings.ReplaceAll(tmp, "'", "''")
	if _, err := db.Exec(fmt.Sprintf(`VACUUM INTO '%s'`, escaped)); err != nil {
		slog.Warn("backup VACUUM INTO failed", "err", err)
		return
	}

	// Rotate only after the new backup succeeded.
	if _, err := os.Stat(cur); err == nil {
		if err := os.Rename(cur, prev); err != nil {
			slog.Warn("backup rotate failed", "err", err)
		}
	}
	if err := os.Rename(tmp, cur); err != nil {
		slog.Warn("backup finalize failed", "err", err)
		return
	}
	slog.Info("backup saved", "path", cur)
}

func (db *DB) migrate(migrationsFS fs.FS) error {
	// Create migrations tracking table
	if _, err := db.Exec(`
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version TEXT PRIMARY KEY,
			applied_at DATETIME DEFAULT CURRENT_TIMESTAMP
		)
	`); err != nil {
		return fmt.Errorf("creating migrations table: %w", err)
	}

	entries, err := fs.ReadDir(migrationsFS, ".")
	if err != nil {
		return fmt.Errorf("reading migrations dir: %w", err)
	}

	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".sql") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)

	for _, name := range names {
		var applied int
		err := db.QueryRow("SELECT COUNT(*) FROM schema_migrations WHERE version = ?", name).Scan(&applied)
		if err != nil {
			return fmt.Errorf("checking migration %s: %w", name, err)
		}
		if applied > 0 {
			continue
		}

		content, err := fs.ReadFile(migrationsFS, name)
		if err != nil {
			return fmt.Errorf("reading migration %s: %w", name, err)
		}

		tx, err := db.Begin()
		if err != nil {
			return fmt.Errorf("beginning transaction for %s: %w", name, err)
		}

		if _, err := tx.Exec(string(content)); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("executing migration %s: %w", name, err)
		}

		if _, err := tx.Exec("INSERT INTO schema_migrations (version) VALUES (?)", name); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("recording migration %s: %w", name, err)
		}

		if err := tx.Commit(); err != nil {
			return fmt.Errorf("committing migration %s: %w", name, err)
		}

		slog.Info("applied migration", "version", name)
	}

	return nil
}
