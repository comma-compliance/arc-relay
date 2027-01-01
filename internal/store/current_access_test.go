package store_test

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"

	"github.com/comma-compliance/arc-relay/internal/store"
	"github.com/comma-compliance/arc-relay/internal/testutil"
)

func TestCredentialsUseCurrentUserRow(t *testing.T) {
	db := testutil.OpenTestDB(t)
	users, sessions, tokens := store.NewUserStore(db), store.NewSessionStore(db), store.NewOAuthTokenStore(db)
	u, err := users.Create("invented-admin", "invented-password", "admin")
	if err != nil {
		t.Fatal(err)
	}
	key, _, err := users.CreateAPIKey(u.ID, "invented-key", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := sessions.Create("invented-session", u.ID, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256([]byte("invented-token"))
	if err := tokens.Create(hex.EncodeToString(hash[:]), u.ID, "client", "", "", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	check := func(role, level string) {
		t.Helper()
		api, err := users.ValidateAPIKey(key)
		if err != nil {
			t.Fatal(err)
		}
		browser, _, ok := sessions.Get("invented-session")
		if !ok {
			t.Fatal("missing session")
		}
		oauth, _, err := tokens.Validate("invented-token")
		if err != nil {
			t.Fatal(err)
		}
		for name, got := range map[string]*store.User{"api": api, "browser": browser, "oauth": oauth} {
			if got == nil || got.Role != role || got.AccessLevel != level {
				t.Fatalf("%s = %+v, want %s/%s", name, got, role, level)
			}
		}
	}
	check("admin", "admin")
	if err := users.UpdateRole(u.ID, "user"); err != nil {
		t.Fatal(err)
	}
	var level string
	if err := db.QueryRow(`SELECT access_level FROM users WHERE id = ?`, u.ID).Scan(&level); err != nil || level != "write" {
		t.Fatalf("stored demotion = %q, %v", level, err)
	}
	check("user", "write")
	// Also repair the effective rights of rows left by earlier releases.
	if _, err := db.Exec(`UPDATE users SET access_level = 'admin' WHERE id = ?`, u.ID); err != nil {
		t.Fatal(err)
	}
	check("user", "write")
	if err := users.UpdateRole(u.ID, "admin"); err != nil {
		t.Fatal(err)
	}
	check("admin", "admin")
	if err := users.UpdateRole(u.ID, "unknown"); err == nil {
		t.Fatal("invalid role accepted")
	}
}

func TestInvitesLoseIssuerAuthority(t *testing.T) {
	for _, change := range []string{"demote", "historical-demotion", "delete"} {
		t.Run(change, func(t *testing.T) {
			db := testutil.OpenTestDB(t)
			users, invites := store.NewUserStore(db), store.NewInviteStore(db)
			u, err := users.Create("invented-issuer", "invented-password", "admin")
			if err != nil {
				t.Fatal(err)
			}
			token, _, err := invites.CreateAccountInvite("admin", "admin", nil, u.ID, time.Now().Add(time.Hour))
			if err != nil {
				t.Fatal(err)
			}
			switch change {
			case "demote":
				err = users.UpdateRole(u.ID, "user")
			case "historical-demotion":
				_, err = db.Exec(`UPDATE users SET role='user' WHERE id=?`, u.ID)
			case "delete":
				err = users.Delete(u.ID)
			}
			if err != nil {
				t.Fatal(err)
			}
			if got, err := invites.Peek(token); err != nil || got != nil {
				t.Fatalf("inactive issuer invite = %+v, %v", got, err)
			}
			tx, err := db.Begin()
			if err != nil {
				t.Fatal(err)
			}
			got, err := invites.ValidateAndConsumeTx(tx, token)
			if rollbackErr := tx.Rollback(); rollbackErr != nil {
				t.Fatal(rollbackErr)
			}
			if err != nil || got != nil {
				t.Fatalf("inactive issuer consumed invite = %+v, %v", got, err)
			}
			if change == "demote" {
				if err := users.UpdateRole(u.ID, "admin"); err != nil {
					t.Fatal(err)
				}
				if got, err := invites.Peek(token); err != nil || got != nil {
					t.Fatalf("old invite revived = %+v, %v", got, err)
				}
			}
		})
	}
}
