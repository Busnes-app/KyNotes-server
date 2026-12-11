package sso

import (
	"database/sql"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Busnes-app/kynotes-server/internal/storage"
)

const (
	plainClient = "client-secret-plaintext-value"
	plainHMAC   = "directory-hmac-secret-plaintext"
)

func sealedDB(t *testing.T) *sql.DB {
	t.Helper()
	st, err := storage.Open(filepath.Join(t.TempDir(), "sso.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st.DB()
}

func raw(t *testing.T, db *sql.DB, key string) string {
	t.Helper()
	var v string
	if err := db.QueryRow(`SELECT value FROM server_settings WHERE key=?`, key).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

func put(t *testing.T, db *sql.DB, key, value string) {
	t.Helper()
	if _, err := db.Exec(`INSERT INTO server_settings(key,value,updated_at) VALUES(?,?,'x') ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value); err != nil {
		t.Fatal(err)
	}
}

func TestSecretsSealedAtRestAndRoundTrip(t *testing.T) {
	db := sealedDB(t)
	store := NewStore(db, testSSOKey)
	in := SSOSettings{Enabled: true, IssuerURL: "https://auth.example.com", ClientID: "kynotes", ClientSecret: plainClient, HMACSecret: plainHMAC}
	if err := store.Save(in); err != nil {
		t.Fatal(err)
	}
	for key, plain := range map[string]string{"sso_client_secret": plainClient, "sso_hmac_secret": plainHMAC} {
		v := raw(t, db, key)
		if !strings.HasPrefix(v, sealedPrefix) || strings.Contains(v, plain) {
			t.Fatalf("%s stored as %q", key, v)
		}
	}
	got := NewStore(db, testSSOKey).Load()
	if got.ClientSecret != plainClient || got.HMACSecret != plainHMAC {
		t.Fatalf("round trip: %+v", got)
	}
	if !store.HMACMatches(raw(t, db, "sso_hmac_secret"), plainHMAC) || store.HMACMatches(raw(t, db, "sso_hmac_secret"), "other") {
		t.Fatal("HMACMatches")
	}
}

func TestClearedSecretStaysEmpty(t *testing.T) {
	db := sealedDB(t)
	store := NewStore(db, testSSOKey)
	if err := store.Save(SSOSettings{IssuerURL: "https://a.example", ClientSecret: plainClient}); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(SSOSettings{IssuerURL: "https://a.example"}); err != nil {
		t.Fatal(err)
	}
	if raw(t, db, "sso_client_secret") != "" || NewStore(db, testSSOKey).Load().ClientSecret != "" {
		t.Fatal("cleared secret not empty")
	}
}

func TestSealedRowSwapAndWrongKeyDoNotOpen(t *testing.T) {
	db := sealedDB(t)
	store := NewStore(db, testSSOKey)
	if err := store.Save(SSOSettings{IssuerURL: "https://a.example", ClientSecret: plainClient, HMACSecret: plainHMAC}); err != nil {
		t.Fatal(err)
	}
	put(t, db, "sso_hmac_secret", raw(t, db, "sso_client_secret"))
	if got := NewStore(db, testSSOKey).Load(); got.HMACSecret != "" {
		t.Fatalf("client blob opened as the directory secret: %q", got.HMACSecret)
	}
	if got := NewStore(db, strings.Repeat("k", 32)).Load(); got.ClientSecret != "" {
		t.Fatal("blob opened under another key")
	}
}

func TestLegacyPlaintextUpgradedIdempotently(t *testing.T) {
	db := sealedDB(t)
	put(t, db, "sso_client_secret", plainClient)
	put(t, db, "sso_hmac_secret", plainHMAC)
	for i := 0; i < 3; i++ { // reruns never double-seal
		if got := NewStore(db, testSSOKey).Load(); got.ClientSecret != plainClient || got.HMACSecret != plainHMAC {
			t.Fatalf("run %d: %+v", i, got)
		}
	}
	first := raw(t, db, "sso_client_secret")
	if !strings.HasPrefix(first, sealedPrefix) || strings.Contains(first, plainClient) {
		t.Fatalf("not upgraded: %q", first)
	}
	NewStore(db, testSSOKey)
	if raw(t, db, "sso_client_secret") != first {
		t.Fatal("an already sealed row was resealed")
	}
}

func TestPartialMigrationFinishes(t *testing.T) {
	db := sealedDB(t)
	put(t, db, "sso_client_secret", plainClient)
	put(t, db, "sso_hmac_secret", plainHMAC)
	// Crash after the first row: only the client secret was upgraded.
	s := &Store{db: db, key: []byte(testSSOKey)}
	if s.readSecret("sso_client_secret") != plainClient {
		t.Fatal("first row")
	}
	if strings.HasPrefix(raw(t, db, "sso_hmac_secret"), sealedPrefix) {
		t.Fatal("second row should still be legacy")
	}
	got := NewStore(db, testSSOKey).Load()
	if got.ClientSecret != plainClient || got.HMACSecret != plainHMAC {
		t.Fatalf("after restart: %+v", got)
	}
	for _, k := range []string{"sso_client_secret", "sso_hmac_secret"} {
		if !strings.HasPrefix(raw(t, db, k), sealedPrefix) {
			t.Fatalf("%s not sealed", k)
		}
	}
}

func TestPlaintextLookingSealedIsMigrated(t *testing.T) {
	db := sealedDB(t)
	put(t, db, "sso_client_secret", "sealed:v1:looks-like-ciphertext")
	if got := NewStore(db, testSSOKey).Load().ClientSecret; got != "sealed:v1:looks-like-ciphertext" {
		t.Fatalf("legacy secret lost: %q", got)
	}
}
