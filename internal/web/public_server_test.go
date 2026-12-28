package web

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/comma-compliance/arc-relay/internal/store"
	"github.com/comma-compliance/arc-relay/internal/testutil"
)

func TestAccessibleServersHideSettingsFromNonAdmins(t *testing.T) {
	db := testutil.OpenTestFileDB(t)
	profiles, servers := store.NewProfileStore(db), store.NewServerStore(db, store.NewConfigEncryptor(""))
	srv := &store.Server{Name: "one", DisplayName: "One", ServerType: store.ServerTypeRemote,
		Config: json.RawMessage(`{"url":"https://h.example/private_path"}`), HealthError: "https://h.example/private_path refused"}
	if err := servers.Create(srv); err != nil {
		t.Fatal(err)
	}
	profile, err := profiles.Create("p", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := profiles.SetPermission(profile.ID, srv.ID, "tool", "any"); err != nil {
		t.Fatal(err)
	}
	h := &Handlers{profileStore: profiles}
	got := h.accessibleServers(&store.User{Role: "user", ProfileID: &profile.ID}, []*store.Server{srv})
	if len(got) != 1 || got[0].Config != nil || strings.Contains(got[0].HealthError, "h.example") {
		t.Fatalf("non-admin sees %+v", got)
	}
	if admin := h.accessibleServers(&store.User{Role: "admin"}, []*store.Server{srv}); admin[0].Config == nil {
		t.Fatal("the admin web login must still see the settings")
	}
}
