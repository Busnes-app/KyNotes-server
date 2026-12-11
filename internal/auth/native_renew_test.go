package auth

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/Busnes-app/kynotes-server/internal/storage"
)

// A renewal computed from limits read before a re-sign-in must not overwrite the fresh limits.
func TestRenewNativeDeviceLosesToAConcurrentReSignIn(t *testing.T) {
	s, err := storage.Open(filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	db := s.DB()
	if storage.OnPostgresTest() {
		for _, q := range []string{
			`UPDATE server_settings SET value='multi' WHERE key='tenancy_mode'`,
			`INSERT INTO server_settings(key,value,updated_at) VALUES('region','local','t'),('cell:local','','t'),('staff_org_id','org_staff','t') ON CONFLICT(key) DO UPDATE SET value=excluded.value`,
		} {
			if _, err := db.Exec(q); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := db.Exec(`INSERT INTO users(id,username,auth_secret_hash,login_salt,login_iterations,created_at,updated_at) VALUES('usr_renew','renew','h','s',1,'now','now')`); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	f := func(d time.Duration) string { return now.Add(d).Format(time.RFC3339) }
	oldIdle, oldHard := f(time.Hour), f(2*time.Hour)
	if _, err := db.Exec(`INSERT INTO devices(id,user_id,public_key,fingerprint,secret_hash,platform,created_at,sso_issuer,expires_at,hard_expires_at) VALUES('dev_renew','usr_renew','k','f','h','android','now','https://idp',?,?)`, oldIdle, oldHard); err != nil {
		t.Fatal(err)
	}
	// The re-sign-in commits fresh limits after the request read the old ones.
	freshIdle, freshHard := f(NativeDeviceIdle), f(NativeDeviceHard)
	if _, err := db.Exec(`UPDATE devices SET expires_at=?,hard_expires_at=? WHERE id='dev_renew'`, freshIdle, freshHard); err != nil {
		t.Fatal(err)
	}
	renewNativeDevice(db, "dev_renew", oldIdle, oldHard, 0, now.Add(90*time.Minute))
	var idle, hard string
	if err := db.QueryRow(`SELECT expires_at,hard_expires_at FROM devices WHERE id='dev_renew'`).Scan(&idle, &hard); err != nil || idle != freshIdle || hard != freshHard {
		t.Fatalf("stale renewal overwrote the re-sign-in: %q %q (%v)", idle, hard, err)
	}
	// With the limits it read, the renewal still lands.
	renewNativeDevice(db, "dev_renew", freshIdle, freshHard, 0, now.Add(NativeDeviceIdle))
	if err := db.QueryRow(`SELECT expires_at FROM devices WHERE id='dev_renew'`).Scan(&idle); err != nil || idle == freshIdle {
		t.Fatalf("renewal with current limits did not apply: %q (%v)", idle, err)
	}
}
