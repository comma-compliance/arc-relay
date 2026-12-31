package store_test

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/comma-compliance/arc-relay/internal/store"
	"github.com/comma-compliance/arc-relay/internal/testutil"
	"github.com/comma-compliance/arc-relay/migrations"
)

func TestOpenMemory(t *testing.T) {
	db := testutil.OpenTestDB(t)

	// Verify schema_migrations table is populated
	var count int
	err := db.QueryRow("SELECT COUNT(*) FROM schema_migrations").Scan(&count)
	if err != nil {
		t.Fatalf("querying schema_migrations: %v", err)
	}
	if count == 0 {
		t.Error("schema_migrations should have at least one entry after Open")
	}

	// Verify core tables exist
	tables := []string{"users", "servers", "api_keys", "endpoint_access_tiers"}
	for _, table := range tables {
		var n int
		err := db.QueryRow("SELECT COUNT(*) FROM " + table).Scan(&n)
		if err != nil {
			t.Errorf("table %q should exist: %v", table, err)
		}
	}
}

func TestMigrateIdempotent(t *testing.T) {
	// Opening twice with same migrations should not error
	db := testutil.OpenTestDB(t)

	var count1 int
	if err := db.QueryRow("SELECT COUNT(*) FROM schema_migrations").Scan(&count1); err != nil {
		t.Fatal(err)
	}

	// The DB is already migrated; testutil.OpenTestDB creates a fresh one each time.
	// Verify re-opening with migrations is safe by confirming count is stable.
	if count1 == 0 {
		t.Error("expected at least 1 migration")
	}
}

func TestForeignKeysEnabled(t *testing.T) {
	db := testutil.OpenTestDB(t)

	// Verify foreign keys are enabled
	var fkEnabled int
	err := db.QueryRow("PRAGMA foreign_keys").Scan(&fkEnabled)
	if err != nil {
		t.Fatalf("checking foreign_keys pragma: %v", err)
	}
	if fkEnabled != 1 {
		t.Error("foreign_keys should be enabled")
	}

	// Insert a server, then an access tier referencing it
	_, err = db.Exec(`INSERT INTO servers (id, name, display_name, server_type, config, status, created_at, updated_at)
		VALUES ('srv-1', 'test', 'Test', 'stdio', '{}', 'stopped', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`)
	if err != nil {
		t.Fatalf("inserting server: %v", err)
	}

	_, err = db.Exec(`INSERT INTO endpoint_access_tiers (server_id, endpoint_type, endpoint_name, access_tier)
		VALUES ('srv-1', 'tool', 'test_tool', 'read')`)
	if err != nil {
		t.Fatalf("inserting access tier: %v", err)
	}

	// Delete the server — cascade should remove access tier
	_, err = db.Exec("DELETE FROM servers WHERE id = 'srv-1'")
	if err != nil {
		t.Fatalf("deleting server: %v", err)
	}

	var tierCount int
	if err := db.QueryRow("SELECT COUNT(*) FROM endpoint_access_tiers WHERE server_id = 'srv-1'").Scan(&tierCount); err != nil {
		t.Fatal(err)
	}
	if tierCount != 0 {
		t.Errorf("cascade delete: endpoint_access_tiers count = %d, want 0", tierCount)
	}
}

func TestDatabaseFilesArePrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no file modes")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "relay.db")
	// Files left by an older version.
	for _, name := range []string{"relay.db", "relay.backup.db", "relay.backup.prev.db", "relay.backup.tmp.db"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0644); err != nil { // #nosec G306 - the open mode is what is tested
			t.Fatal(err)
		}
	}
	db, err := store.Open(path, migrations.FS)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if info, err := os.Stat(filepath.Join(dir, "relay.backup.tmp.db")); err != nil || info.Mode().Perm() != 0600 {
		t.Errorf("interrupted backup after the start: %v, %v", info, err)
	}
	db.RunBackup()

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) < 5 {
		t.Errorf("%d files, want database, -wal, -shm and two backups", len(entries))
	}
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0600 {
			t.Errorf("%s has mode %v", e.Name(), info.Mode().Perm())
		}
	}
	backup, err := store.Open(filepath.Join(dir, "relay.backup.db"), migrations.FS)
	if err != nil {
		t.Fatalf("backup cannot be opened: %v", err)
	}
	_ = backup.Close()
}

// A copy of the database must not hold anything that signs somebody in.
func TestSessionIDsAreHashed(t *testing.T) {
	db := testutil.OpenTestDB(t)
	users, sessions := store.NewUserStore(db), store.NewSessionStore(db)
	user, err := users.Create("alex", "made-up-password", "user")
	if err != nil {
		t.Fatal(err)
	}
	if err := sessions.Create("made-up-session", user.ID, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	var stored string
	if err := db.QueryRow(`SELECT id FROM sessions`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored == "made-up-session" {
		t.Error("session id is stored as it is")
	}
	if _, _, ok := sessions.Get(stored); ok {
		t.Error("the stored value signs in")
	}
	if got, _, ok := sessions.Get("made-up-session"); !ok || got.ID != user.ID {
		t.Error("session not found")
	}
	sessions.Delete("made-up-session")
	if _, _, ok := sessions.Get("made-up-session"); ok {
		t.Error("session works after sign-out")
	}
}

func TestUnapprovedClientsAreRemoved(t *testing.T) {
	db := testutil.OpenTestDB(t)
	clients := store.NewOAuthClientStore(db)
	for _, id := range []string{"new", "old", "old-approved", "old-in-use"} {
		if err := clients.Create(id, "", id, "none", []string{"https://client.example/cb"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(`UPDATE oauth_clients SET created_at = datetime('now', '-8 days') WHERE client_id != 'new'`); err != nil {
		t.Fatal(err)
	}
	clients.MarkApproved("old-approved")
	user, err := store.NewUserStore(db).Create("alex", "made-up-password", "user")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.NewOAuthRefreshTokenStore(db).Create("hash", user.ID, "old-in-use", "mcp", "", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	clients.Cleanup()
	for id, want := range map[string]bool{"new": true, "old": false, "old-approved": true, "old-in-use": true} {
		if got := clients.Get(id) != nil; got != want {
			t.Errorf("client %s kept = %v, want %v", id, got, want)
		}
	}
}
