package auth

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/Busnes-app/kynotes-server/internal/storage"
)

func TestCheckDeviceDoesNotReserveSharedLockout(t *testing.T) {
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
	const (
		userID   = "usr_check_device"
		deviceID = "dev_check_device"
		secret   = "very-strong-device-secret-value"
	)
	if _, err := db.Exec(`INSERT INTO users(id,username,auth_secret_hash,login_salt,login_iterations,created_at,updated_at) VALUES(?,?,'h','s',1,'now','now')`, userID, "checkdev"); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	sum := sha256.Sum256([]byte(secret))
	hash := "sha256:" + hex.EncodeToString(sum[:])
	if storage.OnPostgresTest() {
		if _, err := db.Exec(`INSERT INTO devices(id,user_id,public_key,fingerprint,secret_hash,platform,created_at,sso_issuer,expires_at,hard_expires_at) VALUES(?,?,'k','fp',?,'android','now','https://idp',?,?)`,
			deviceID, userID, hash, now.Add(NativeDeviceIdle).Format(time.RFC3339), now.Add(NativeDeviceHard).Format(time.RFC3339)); err != nil {
			t.Fatal(err)
		}
	} else if _, err := db.Exec(`INSERT INTO devices(id,user_id,public_key,fingerprint,secret_hash,platform,created_at) VALUES(?,?,'k','fp',?,'android','now')`,
		deviceID, userID, hash); err != nil {
		t.Fatal(err)
	}

	reqWith := func(sec string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/objects/obj_1", nil)
		r.Header.Set("X-Kynotes-Device-Id", deviceID)
		r.Header.Set("X-Kynotes-Device-Secret", sec)
		r.RemoteAddr = "198.51.100.42:5555"
		r.Pattern = "GET /api/v1/objects/{id}" // as the mux sets it: a native device's allow-list reads it
		return r
	}
	// 12 intake-only CheckDevice calls (exceeding the 10-failure lockout limit) must leave zero strikes.
	for i := range 12 {
		d, ok := CheckDevice(db, reqWith(secret), now)
		if !ok || d.UserID != userID {
			t.Fatalf("CheckDevice attempt %d failed: ok=%v user=%q", i, ok, d.UserID)
		}
	}
	if storage.OnPostgresTest() {
		var rows int
		if err := db.QueryRow(`SELECT count(*) FROM replica_lockouts WHERE namespace='device'`).Scan(&rows); err != nil {
			t.Fatal(err)
		}
		if rows != 0 {
			t.Fatalf("CheckDevice left %d rows in replica_lockouts for namespace=device", rows)
		}
	}

	// Route-time RequireDevice must still succeed.
	okHandler := RequireDevice(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	rec := httptest.NewRecorder()
	okHandler.ServeHTTP(rec, reqWith(secret))
	if rec.Code != http.StatusOK {
		t.Fatalf("RequireDevice after 12 CheckDevice calls returned %d %s", rec.Code, rec.Body)
	}

	// Once actually locked out via wrong secrets on RequireDevice, CheckDevice must also refuse.
	for range 10 {
		badRec := httptest.NewRecorder()
		okHandler.ServeHTTP(badRec, reqWith("wrong-secret"))
		if badRec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 on wrong secret, got %d", badRec.Code)
		}
	}
	if _, ok := CheckDevice(db, reqWith(secret), time.Now().UTC()); ok {
		t.Fatal("CheckDevice accepted a device that is actively locked out")
	}
}
