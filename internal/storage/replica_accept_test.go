package storage

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReplicaAcceptKeepsBindingsKeyAndAuditsNamesOnly(t *testing.T) {
	a, b := sharedReplicas(t)
	key := strings.Repeat("k", 32)
	fields := map[string]string{"tenancy_mode": "multi", "staff_org_id": "org_staff", "region": "local", "sso": "old-private-secret"}
	if err := VerifyReplicaConfig(t.Context(), a, key, fields); err != nil {
		t.Fatal(err)
	}
	changed := map[string]string{"tenancy_mode": "multi", "staff_org_id": "org_staff", "region": "local", "sso": "new-private-secret"}
	if err := AcceptReplicaConfig(t.Context(), a, key, changed); err != nil {
		t.Fatal(err)
	}
	if err := VerifyReplicaConfig(t.Context(), b, key, changed); err != nil {
		t.Fatal(err)
	}
	var reason string
	if err := a.QueryRow(`SELECT reason_code FROM audit_events WHERE event='admin.replica_config_accepted'`).Scan(&reason); err != nil || reason != "fields=sso" {
		t.Fatalf("accept audit %q %v", reason, err)
	}
	for _, kind := range []string{"key", "tenancy_mode", "staff_org_id", "region"} {
		next := map[string]string{}
		for name, value := range changed {
			next[name] = value
		}
		candidate := key
		if kind == "key" {
			candidate = strings.Repeat("q", 32)
		} else {
			next[kind] = "different"
		}
		if err := AcceptReplicaConfig(t.Context(), a, candidate, next); err == nil {
			t.Fatalf("accepted changed %s", kind)
		}
		if err := VerifyReplicaConfig(t.Context(), b, key, changed); err != nil {
			t.Fatal("refusal changed fingerprint")
		}
	}
	if _, err := a.Exec(`CREATE FUNCTION deny_accept() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.event='admin.replica_config_accepted' THEN RAISE EXCEPTION 'test audit unavailable'; END IF; RETURN NEW; END $$; CREATE TRIGGER deny_accept BEFORE INSERT ON audit_events FOR EACH ROW EXECUTE FUNCTION deny_accept()`); err != nil {
		t.Fatal(err)
	}
	if err := AcceptReplicaConfig(t.Context(), a, key, fields); err == nil {
		t.Fatal("unaudited config acceptance succeeded")
	}
	if err := VerifyReplicaConfig(t.Context(), b, key, changed); err != nil {
		t.Fatal("failed audit changed config")
	}
}

// Accepting a changed fixed SSO configuration ends native sign-ins as expired, never as revoked, with
// their bindings and allowances, and SSO sessions, as a mutable-settings change does; an unchanged
// acceptance does not.
func TestReplicaAcceptEndsNativeSignInsOnSSOChange(t *testing.T) {
	a, _ := sharedReplicas(t)
	key := strings.Repeat("k", 32)
	fields := map[string]string{"tenancy_mode": "multi", "staff_org_id": "org_staff", "region": "local", "sso": "old"}
	if err := VerifyReplicaConfig(t.Context(), a, key, fields); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO users(id,username,auth_secret_hash,login_salt,login_iterations,created_at,updated_at) VALUES('usr_n','n','opaque','opaque',100000,'now','now')`,
		`INSERT INTO devices(id,user_id,public_key,fingerprint,secret_hash,platform,created_at,sso_issuer,expires_at) VALUES('dev_n','usr_n','k','f','h','android','now','https://idp','2999-01-01T00:00:00Z')`,
		`INSERT INTO devices(id,user_id,public_key,fingerprint,secret_hash,platform,created_at) VALUES('dev_legacy','usr_n','k','g','h','unknown','now')`,
		`INSERT INTO sso_device_keyring_bindings(device_id,binding,delivered,expires_at) VALUES('dev_n','{}',1,9999999999)`,
		`INSERT INTO sso_device_key_setup(device_id,expires_at) VALUES('dev_n',9999999999)`,
	} {
		if _, err := a.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	state := func() (expires, revoked string, left int) {
		if err := a.QueryRow(`SELECT (SELECT expires_at FROM devices WHERE id='dev_n'),(SELECT max(revoked_at) FROM devices),(SELECT count(*) FROM sso_device_keyring_bindings)+(SELECT count(*) FROM sso_device_key_setup)`).Scan(&expires, &revoked, &left); err != nil {
			t.Fatal(err)
		}
		return
	}
	if err := AcceptReplicaConfig(t.Context(), a, key, fields); err != nil {
		t.Fatal(err)
	}
	if e, r, left := state(); e != "2999-01-01T00:00:00Z" || r != "" || left != 2 {
		t.Fatalf("an unchanged acceptance ended the device: expires %q, revoked %q, %d rows left", e, r, left)
	}
	fields["sso"] = "rotated"
	if err := AcceptReplicaConfig(t.Context(), a, key, fields); err != nil {
		t.Fatal(err)
	}
	if e, r, left := state(); e == "" || e >= time.Now().UTC().Format(time.RFC3339) || r != "" || left != 0 {
		t.Fatalf("after a rotation: native expires %q, revoked %q, %d rows left", e, r, left)
	}
}

func TestReplicaAcceptRefusesSingleModeWithoutWrites(t *testing.T) {
	st, err := openSQLite(filepath.Join(t.TempDir(), "single.db"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := AcceptReplicaConfig(t.Context(), st.DB(), strings.Repeat("k", 32), map[string]string{}); err == nil {
		t.Fatal("single config accepted")
	}
	var n int
	if err := st.DB().QueryRow(`SELECT count(*) FROM server_settings WHERE key='replica_config_fingerprint'`).Scan(&n); err != nil || n != 0 {
		t.Fatal("single config record written")
	}
}
