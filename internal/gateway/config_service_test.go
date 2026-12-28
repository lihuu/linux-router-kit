package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"linux-router-kit/internal/configdb"
	"linux-router-kit/internal/nettxn"
	"linux-router-kit/internal/router"
)

func TestConfigAPI_ReadOnlyZeroSideEffectsAndOptimisticConflict409(t *testing.T) {
	origDB := configDBPath
	origStore := store
	t.Cleanup(func() {
		configDBPath = origDB
		store = origStore
	})

	tmp := t.TempDir()
	missingDB := filepath.Join(tmp, "nonexistent", "router.db")
	configDBPath = missingDB
	store = nettxn.Store{Netplan: filepath.Join(tmp, "netplan"), State: filepath.Join(tmp, "state")}

	// Read-only config_meta & config_rules_page on missing DB must NOT create directories or files.
	metaRes, err := api(request{Action: "config_meta"})
	if err != nil {
		t.Fatalf("config_meta on missing db: %v", err)
	}
	metaMap := metaRes.(map[string]any)
	if metaMap["db_present"] != false {
		t.Fatalf("expected db_present=false, got %+v", metaMap)
	}
	if _, err := os.Stat(filepath.Dir(missingDB)); !os.IsNotExist(err) {
		t.Fatalf("read-only config_meta must not create DB directory, stat err=%v", err)
	}

	// Now initialize a SQLite config DB in sqlite_managed mode.
	dbPath := filepath.Join(tmp, "db", "router.db")
	configDBPath = dbPath
	st, err := configdb.Open(dbPath, configdb.OpenOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := st.SetActiveMode(ctx, "sqlite_managed"); err != nil {
		t.Fatal(err)
	}
	rev, err := st.SaveNetworkConfig(ctx, 1, "test", "init", configdb.NetworkConfig{
		Configured: true,
		Router: router.Config{
			WAN: router.WAN{Interface: "eth0", Mode: "dhcp"},
			LAN: router.LAN{
				Interfaces:  []string{"eth1"},
				AddressCIDR: "192.168.2.1/24",
				DHCPStart:   "192.168.2.50",
				DHCPEnd:     "192.168.2.200",
				Management:  []router.Service{{Protocol: "tcp", Port: 22}},
			},
			ExpectedMAC: map[string]string{"eth0": "02:00:00:00:00:01", "eth1": "02:00:00:00:00:02"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	rev, err = st.SaveDAEConfig(ctx, rev, "test", configdb.DAEConfig{
		Mode: "managed_custom", LANInterface: "br-lan", FallbackOutbound: "direct",
	})
	if err != nil {
		t.Fatal(err)
	}
	_, rev, err = st.UpsertDAESubscription(ctx, rev, "test", configdb.DAESubscription{
		Name: "main_sub", URL: "https://sub.example.test/api?token=SYNTHETIC_API_SECRET", Enabled: true, Position: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	// Preview must succeed side-effect-free and redact secrets.
	prevRes, err := api(request{Action: "config_preview"})
	if err != nil {
		t.Fatalf("config_preview: %v", err)
	}
	prevJSON, _ := json.Marshal(prevRes)
	if strings.Contains(string(prevJSON), "SYNTHETIC_API_SECRET") {
		t.Fatalf("config_preview leaked subscription secret:\n%s", prevJSON)
	}

	// Bulk import rules via HTTP handler and verify stale base_revision returns structured 409 JSON.
	h := handler(strings.Repeat("t", 48), "192.168.2.1:8443")
	callHTTP := func(payload map[string]any) *httptest.ResponseRecorder {
		body, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPost, "https://192.168.2.1:8443/api", bytes.NewReader(body))
		req.Host = "192.168.2.1:8443"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+strings.Repeat("t", 48))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	okRec := callHTTP(map[string]any{
		"action": "config_dae_mutate",
		"config_dae_mutate": map[string]any{
			"op":            "import_rules_text",
			"base_revision": rev,
			"replace_all":   true,
			"rules_text":    "DOMAIN-SUFFIX,example.test,proxy\nDOMAIN,ads.example.test,reject\n",
			"fallback":      "direct",
		},
	})
	if okRec.Code != http.StatusOK {
		t.Fatalf("import_rules_text status=%d body=%s", okRec.Code, okRec.Body.String())
	}

	// Stale base_revision must return 409 with current_revision!
	staleRec := callHTTP(map[string]any{
		"action": "config_dae_mutate",
		"config_dae_mutate": map[string]any{
			"op":            "set_fallback",
			"base_revision": rev, // stale!
			"fallback":      "proxy",
		},
	})
	if staleRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 on stale revision, got %d: %s", staleRec.Code, staleRec.Body.String())
	}
	var conflictBody map[string]any
	if err := json.Unmarshal(staleRec.Body.Bytes(), &conflictBody); err != nil {
		t.Fatalf("expected JSON conflict body, got %q", staleRec.Body.String())
	}
	if conflictBody["conflict"] != true {
		t.Fatalf("expected conflict=true in 409 response: %+v", conflictBody)
	}

	// Raw routing overwrite must be rejected in sqlite_managed mode.
	rawRec := callHTTP(map[string]any{
		"action": "config_dae_mutate",
		"config_dae_mutate": map[string]any{
			"op":               "raw_routing_overwrite",
			"base_revision":    rev + 2,
			"raw_routing_body": "fallback: direct",
		},
	})
	if rawRec.Code != http.StatusConflict {
		t.Fatalf("expected raw_routing_overwrite rejected in sqlite_managed mode, got %d", rawRec.Code)
	}
}
