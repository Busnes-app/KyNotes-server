package sso

import (
	"bytes"
	"context"
	"database/sql"
	"os"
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
	s := &Store{db: db, key: []byte(testSSOKey)}
	sealedClient, err := s.seal("sso_client_secret", plainClient)
	if err != nil {
		t.Fatal(err)
	}
	put(t, db, "sso_client_secret", sealedClient)
	put(t, db, "sso_hmac_secret", plainHMAC)

	store, err := OpenStore(context.Background(), db, testSSOKey)
	if err != nil {
		t.Fatal(err)
	}
	got := store.Load()
	if got.ClientSecret != plainClient || got.HMACSecret != plainHMAC {
		t.Fatalf("after restart: %+v", got)
	}
	if raw(t, db, "sso_client_secret") != sealedClient {
		t.Fatal("already sealed client secret was resealed")
	}
	if !strings.HasPrefix(raw(t, db, "sso_hmac_secret"), sealedPrefix) {
		t.Fatal("sso_hmac_secret not sealed")
	}
}

func TestPlaintextLookingSealedIsMigrated(t *testing.T) {
	db := sealedDB(t)
	put(t, db, "sso_client_secret", "sealed:v1:looks-like-ciphertext")
	store, err := OpenStore(context.Background(), db, testSSOKey)
	if err != nil {
		t.Fatal(err)
	}
	if got := store.Load().ClientSecret; got != "sealed:v1:looks-like-ciphertext" {
		t.Fatalf("legacy secret lost: %q", got)
	}
}

func assertMarkersAbsent(t *testing.T, dbPath string, markers ...string) {
	t.Helper()
	for _, p := range []string{dbPath, dbPath + "-wal"} {
		data, err := os.ReadFile(p)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			t.Fatalf("read %s: %v", p, err)
		}
		for _, m := range markers {
			if bytes.Contains(data, []byte(m)) {
				t.Fatalf("plaintext marker %q still present in %s (%d bytes)", m, filepath.Base(p), len(data))
			}
		}
	}
}

func TestLegacyPlaintextPurgedFromSQLiteFileAndWAL(t *testing.T) {
	storage.SkipOnPostgres(t, "inspects SQLite database and WAL files on disk")

	const (
		clientMarker = "LEGACY-CLIENT-SECRET-MARKER-9f8e7d6c5b4a3210"
		hmacMarker   = "LEGACY-HMAC-SECRET-MARKER-0123456789abcdef"
	)

	t.Run("closed legacy database", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "legacy.sqlite")
		st, err := storage.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		put(t, st.DB(), "sso_enabled", "true")
		put(t, st.DB(), "sso_issuer_url", "https://issuer.example")
		put(t, st.DB(), "sso_client_id", "kynotes")
		put(t, st.DB(), "sso_client_secret", clientMarker)
		put(t, st.DB(), "sso_hmac_secret", hmacMarker)
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}

		// Confirm the legacy plaintext is physically present in the closed DB before migration.
		before, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(before, []byte(clientMarker)) || !bytes.Contains(before, []byte(hmacMarker)) {
			t.Fatal("expected legacy plaintext markers in closed DB before migration")
		}

		// Reopen, migrate, and verify while the store remains open and running.
		reopened, err := storage.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer reopened.Close()

		store, err := OpenStore(context.Background(), reopened.DB(), testSSOKey)
		if err != nil {
			t.Fatalf("OpenStore: %v", err)
		}

		assertMarkersAbsent(t, path, clientMarker, hmacMarker)

		got := store.Load()
		if got.ClientSecret != clientMarker || got.HMACSecret != hmacMarker || !got.Enabled {
			t.Fatalf("reopened settings mismatch: %+v", got)
		}
		if !store.HMACMatches(raw(t, reopened.DB(), "sso_hmac_secret"), hmacMarker) {
			t.Fatal("HMACMatches failed after migration")
		}
		var pending int
		if err := reopened.DB().QueryRow(`SELECT count(*) FROM server_settings WHERE key=?`, purgePendingKey).Scan(&pending); err != nil || pending != 0 {
			t.Fatalf("purge pending marker left behind: count=%d err=%v", pending, err)
		}
		// Reopened store remains writable and readable.
		got.ClientID = "kynotes-updated"
		if err := store.Save(got); err != nil {
			t.Fatalf("Save on reopened store: %v", err)
		}
		assertMarkersAbsent(t, path, clientMarker, hmacMarker)
	})

	t.Run("uncheckpointed WAL plaintext is purged", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "wal-legacy.sqlite")
		st, err := storage.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		put(t, st.DB(), "sso_client_secret", clientMarker)
		put(t, st.DB(), "sso_hmac_secret", hmacMarker)

		walBefore, err := os.ReadFile(path + "-wal")
		if err != nil {
			t.Fatalf("read WAL before migration: %v", err)
		}
		if !bytes.Contains(walBefore, []byte(clientMarker)) || !bytes.Contains(walBefore, []byte(hmacMarker)) {
			t.Fatal("expected legacy plaintext markers in WAL before migration")
		}

		store, err := OpenStore(context.Background(), st.DB(), testSSOKey)
		if err != nil {
			t.Fatalf("OpenStore: %v", err)
		}
		assertMarkersAbsent(t, path, clientMarker, hmacMarker)
		if got := store.Load(); got.ClientSecret != clientMarker || got.HMACSecret != hmacMarker {
			t.Fatalf("settings after WAL migration: %+v", got)
		}
	})

	t.Run("blocked checkpoint fails and retry completes purge", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "blocked.sqlite")
		st, err := storage.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		put(t, st.DB(), "sso_client_secret", clientMarker)
		put(t, st.DB(), "sso_hmac_secret", hmacMarker)
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}

		reopened, err := storage.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer reopened.Close()

		// Hold an active read transaction on a second handle to block WAL truncation.
		reader, err := sql.Open("sqlite", "file:"+path+"?mode=ro&_pragma=busy_timeout(100)")
		if err != nil {
			t.Fatal(err)
		}
		defer reader.Close()
		rtx, err := reader.Begin()
		if err != nil {
			t.Fatal(err)
		}
		var dummy string
		if err := rtx.QueryRow(`SELECT value FROM server_settings WHERE key='sso_client_secret'`).Scan(&dummy); err != nil {
			t.Fatal(err)
		}

		// Migration must fail instead of silently leaving plaintext in the DB/WAL.
		if _, err := OpenStore(context.Background(), reopened.DB(), testSSOKey); err == nil {
			t.Fatal("expected OpenStore to fail while WAL checkpoint is blocked")
		}
		// Purge-pending marker must remain so the next startup finishes the purge.
		if got := raw(t, reopened.DB(), purgePendingKey); got != "1" {
			t.Fatalf("expected purgePendingKey='1', got %q", got)
		}

		// Release reader; retry must complete the purge and remove every marker byte.
		_ = rtx.Rollback()
		_ = reader.Close()

		store, err := OpenStore(context.Background(), reopened.DB(), testSSOKey)
		if err != nil {
			t.Fatalf("retry OpenStore: %v", err)
		}
		assertMarkersAbsent(t, path, clientMarker, hmacMarker)
		if got := store.Load(); got.ClientSecret != clientMarker || got.HMACSecret != hmacMarker {
			t.Fatalf("settings after retry: %+v", got)
		}
	})
}

func TestOpenStorePropagatesMigrationFailure(t *testing.T) {
	t.Run("invalid key aborts and rolls back both rows", func(t *testing.T) {
		db := sealedDB(t)
		put(t, db, "sso_client_secret", plainClient)
		put(t, db, "sso_hmac_secret", plainHMAC)

		if _, err := OpenStore(context.Background(), db, "too-short"); err == nil {
			t.Fatal("expected OpenStore to fail with short key")
		}
		// Both rows remain untouched because sealing runs in a single transaction.
		if raw(t, db, "sso_client_secret") != plainClient || raw(t, db, "sso_hmac_secret") != plainHMAC {
			t.Fatal("failed migration partially modified rows")
		}
	})

	t.Run("database error propagates", func(t *testing.T) {
		db := sealedDB(t)
		if _, err := db.Exec(`DROP TABLE server_settings`); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenStore(context.Background(), db, testSSOKey); err == nil {
			t.Fatal("expected OpenStore to fail when server_settings is missing")
		}
	})
}

func TestLegacyPlaintextPostgresVacuumRewritesTable(t *testing.T) {
	if !storage.OnPostgresTest() {
		t.Skip("PostgreSQL only: verifies VACUUM FULL rewrites server_settings relfilenode")
	}
	db := sealedDB(t)
	put(t, db, "sso_client_secret", plainClient)
	put(t, db, "sso_hmac_secret", plainHMAC)

	var beforeNode int64
	if err := db.QueryRow(`SELECT relfilenode FROM pg_class WHERE oid = 'server_settings'::regclass`).Scan(&beforeNode); err != nil {
		t.Fatal(err)
	}

	store, err := OpenStore(context.Background(), db, testSSOKey)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	if got := store.Load(); got.ClientSecret != plainClient || got.HMACSecret != plainHMAC {
		t.Fatalf("settings mismatch: %+v", got)
	}

	var afterNode int64
	if err := db.QueryRow(`SELECT relfilenode FROM pg_class WHERE oid = 'server_settings'::regclass`).Scan(&afterNode); err != nil {
		t.Fatal(err)
	}
	if afterNode == beforeNode {
		t.Fatalf("expected VACUUM FULL server_settings to allocate a new relfilenode (stayed %d)", afterNode)
	}

	// Second OpenStore with already-sealed rows must not run VACUUM FULL again.
	if _, err := OpenStore(context.Background(), db, testSSOKey); err != nil {
		t.Fatalf("second OpenStore: %v", err)
	}
	var thirdNode int64
	if err := db.QueryRow(`SELECT relfilenode FROM pg_class WHERE oid = 'server_settings'::regclass`).Scan(&thirdNode); err != nil {
		t.Fatal(err)
	}
	if thirdNode != afterNode {
		t.Fatalf("unexpected VACUUM FULL when no legacy secrets remained (%d -> %d)", afterNode, thirdNode)
	}
}
