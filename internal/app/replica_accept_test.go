package app

import (
	"bytes"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Busnes-app/kynotes-server/internal/config"
	"github.com/Busnes-app/kynotes-server/internal/logging"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

func replicaMaintenanceTarget(t *testing.T) (*storage.Store, string) {
	t.Helper()
	if !storage.OnPostgresTest() {
		t.Skip("native PostgreSQL maintenance")
	}
	st, err := storage.Open(filepath.Join(t.TempDir(), "target.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	for _, q := range []string{`UPDATE server_settings SET value='multi' WHERE key='tenancy_mode'`, `INSERT INTO orgs(id,status,home_region) VALUES('org_staff','active','eu')`, `INSERT INTO server_settings(key,value,updated_at) VALUES('staff_org_id','org_staff','t'),('region','eu','t'),('cell:eu','','t')`} {
		if _, err := st.DB().Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	var schema string
	if err := st.DB().QueryRow(`SELECT current_schema()`).Scan(&schema); err != nil {
		t.Fatal(err)
	}
	dsn, err := url.Parse(os.Getenv("KYNOTES_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	query := dsn.Query()
	query.Set("search_path", schema)
	dsn.RawQuery = query.Encode()
	replicaEnvironment(t)
	t.Setenv("KYNOTES_DB_DSN", dsn.String())
	t.Setenv("KYNOTES_TENANCY", "multi")
	t.Setenv("KYNOTES_SERVER_BIND", "127.0.0.1:8080")
	t.Setenv("KYNOTES_SERVER_DEV_INSECURE_COOKIES", "true")
	dir := t.TempDir()
	t.Setenv("KYNOTES_DATA_DIR", dir)
	return st, filepath.Join(dir, "config.yaml")
}

func TestReplicaMaintenanceUsesFullFingerprintAndRetainedKey(t *testing.T) {
	st, path := replicaMaintenanceTarget(t)
	c, err := config.LoadReplicaMaintenance(path)
	if err != nil {
		t.Fatal(err)
	}
	c, in, err := readReplicaInputs(c)
	if err != nil {
		t.Fatal(err)
	}
	if err := storage.VerifyReplicaConfig(t.Context(), st.DB(), c.Secrets.ServerSaltKey, replicaFields(c, in)); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KYNOTES_SSO_CLIENT_SECRET", "new-private-client-secret")
	if err := AcceptReplicaConfiguration(t.Context(), path); err != nil {
		t.Fatal(err)
	}
	c, in, err = readReplicaInputs(c)
	if err != nil {
		t.Fatal(err)
	}
	if err := storage.VerifyReplicaConfig(t.Context(), st.DB(), c.Secrets.ServerSaltKey, replicaFields(c, in)); err != nil {
		t.Fatal(err)
	}
	var reason string
	if err := st.DB().QueryRow(`SELECT reason_code FROM audit_events WHERE event='admin.replica_config_accepted'`).Scan(&reason); err != nil || reason != "fields=sso" {
		t.Fatalf("audit %q %v", reason, err)
	}
	t.Setenv("KYNOTES_SECRETS_SERVER_SALT_KEY", strings.Repeat("z", 32))
	if err := AcceptReplicaConfiguration(t.Context(), path); err == nil {
		t.Fatal("retained encryption key rotated")
	}
	t.Setenv("KYNOTES_SECRETS_SERVER_SALT_KEY", c.Secrets.ServerSaltKey)
	t.Setenv("KYNOTES_STAFF_ORG_ID", "org_customer")
	if err := AcceptReplicaConfiguration(t.Context(), path); err == nil {
		t.Fatal("wrong recorded target accepted")
	}
	if err := storage.VerifyReplicaConfig(t.Context(), st.DB(), c.Secrets.ServerSaltKey, replicaFields(c, in)); err != nil {
		t.Fatal("refusal changed fingerprint", err)
	}
	if _, err := config.Load(path); err == nil {
		t.Fatal("maintenance enabled hosted startup")
	}
}

// A multi-tenant server makes no account from its environment, and an administrator of another
// organisation doesn't stand in for a missing staff administrator.
func TestMultiModeRefusesPasswordBootstrap(t *testing.T) {
	st, _ := replicaMaintenanceTarget(t)
	c := config.Defaults()
	for _, name := range []string{"BOOTSTRAP_ADMIN_PASS", "BOOTSTRAP_EVERYDAY_USER", "BOOTSTRAP_EVERYDAY_PASS"} {
		t.Setenv(name, "")
	}
	t.Setenv("BOOTSTRAP_ADMIN_USER", "admin") // docker-compose.yml always sets it
	if err := EnsureBootstrapAdmin(st.DB(), c); err != nil {
		t.Fatalf("empty settings: %v", err)
	}
	log := logging.New(&bytes.Buffer{}, "info", "json")
	for _, name := range []string{"BOOTSTRAP_ADMIN_PASS", "BOOTSTRAP_EVERYDAY_USER", "BOOTSTRAP_EVERYDAY_PASS"} {
		t.Setenv(name, "fixture-value")
		for what, err := range map[string]error{"bootstrap": EnsureBootstrapAdmin(st.DB(), c), "start": serveReplica(t.Context(), c, log)} {
			if err == nil || !strings.Contains(err.Error(), name) || strings.Contains(err.Error(), "fixture-value") {
				t.Errorf("%s with %s: %v", what, name, err)
			}
		}
		t.Setenv(name, "")
	}
	var n int
	if err := st.DB().QueryRow(`SELECT count(*) FROM users`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("accounts made: %d %v", n, err)
	}
	if _, err := st.DB().Exec(`INSERT INTO users(id,username,auth_secret_hash,login_salt,login_iterations,role,account_kind,status,created_at,updated_at) VALUES('usr_customer_admin','customer-admin','','',600000,'admin','admin','active','t','t')`); err != nil {
		t.Fatal(err)
	}
	if !WarnWithoutAdmin(st.DB(), log) {
		t.Fatal("customer administrator masked missing staff")
	}
}
