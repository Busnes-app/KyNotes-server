package sso

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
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

func TestPostMigrationPlaintextRejected(t *testing.T) {
	for _, tc := range []struct {
		name      string
		rowKey    string
		plaintext string
	}{
		{name: "client secret", rowKey: "sso_client_secret", plaintext: "injected-post-migration-client"},
		{name: "directory secret", rowKey: "sso_hmac_secret", plaintext: "injected-post-migration-hmac-1234"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := sealedDB(t)
			store, err := OpenStore(context.Background(), db, testSSOKey)
			if err != nil {
				t.Fatalf("initial OpenStore: %v", err)
			}
			if err := store.Save(SSOSettings{
				Enabled:      true,
				IssuerURL:    "https://issuer.example",
				ClientID:     "kynotes",
				ClientSecret: plainClient,
				HMACSecret:   plainHMAC,
			}); err != nil {
				t.Fatalf("Save: %v", err)
			}

			// Simulate plaintext written directly after migration has already completed.
			put(t, db, tc.rowKey, tc.plaintext)

			if _, err := OpenStore(context.Background(), db, testSSOKey); !errors.Is(err, ErrUnsealedSecret) {
				t.Fatalf("expected OpenStore ErrUnsealedSecret for post-migration plaintext in %s, got %v", tc.rowKey, err)
			}
			if err := store.Reload(); !errors.Is(err, ErrUnsealedSecret) {
				t.Fatalf("expected Reload ErrUnsealedSecret for post-migration plaintext in %s, got %v", tc.rowKey, err)
			}
			// Must never silently seal post-migration plaintext.
			if got := raw(t, db, tc.rowKey); got != tc.plaintext {
				t.Fatalf("post-migration plaintext in %s was modified to %q", tc.rowKey, got)
			}
			if tc.rowKey == "sso_hmac_secret" && store.HMACMatches(raw(t, db, tc.rowKey), tc.plaintext) {
				t.Fatal("HMACMatches accepted post-migration plaintext")
			}
		})
	}
}

func TestLegacyPlaintextWithSealedPrefixIsMigratedAndPurged(t *testing.T) {
	const (
		clientMarker = "LEGACY-PREFIX-CLIENT-0123456789abcdef"
		hmacMarker   = "LEGACY-PREFIX-HMAC-fedcba9876543210"
		legacyClient = sealedPrefix + clientMarker
		legacyHMAC   = sealedPrefix + hmacMarker
	)

	path := filepath.Join(t.TempDir(), "prefix-legacy.sqlite")
	st, err := storage.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	put(t, st.DB(), "sso_enabled", "true")
	put(t, st.DB(), "sso_issuer_url", "https://issuer.example")
	put(t, st.DB(), "sso_client_id", "kynotes")
	put(t, st.DB(), "sso_client_secret", legacyClient)
	put(t, st.DB(), "sso_hmac_secret", legacyHMAC)
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := storage.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()

	store, err := OpenStore(context.Background(), reopened.DB(), testSSOKey)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	got := store.Load()
	if got.ClientSecret != legacyClient || got.HMACSecret != legacyHMAC {
		t.Fatalf("legacy secrets starting with sealedPrefix not preserved: got client=%q hmac=%q", got.ClientSecret, got.HMACSecret)
	}
	storedClient := raw(t, reopened.DB(), "sso_client_secret")
	storedHMAC := raw(t, reopened.DB(), "sso_hmac_secret")
	if storedClient == legacyClient || strings.Contains(storedClient, clientMarker) {
		t.Fatalf("sso_client_secret was not sealed: %q", storedClient)
	}
	if storedHMAC == legacyHMAC || strings.Contains(storedHMAC, hmacMarker) {
		t.Fatalf("sso_hmac_secret was not sealed: %q", storedHMAC)
	}
	if !store.HMACMatches(storedHMAC, legacyHMAC) {
		t.Fatal("HMACMatches failed for migrated legacy secret with sealedPrefix")
	}
	if !storage.OnPostgresTest() {
		assertMarkersAbsent(t, path, clientMarker, hmacMarker)
	}
	if ver := raw(t, reopened.DB(), sealingVersionKey); ver != "1" {
		t.Fatalf("expected %s=1 after migration, got %q", sealingVersionKey, ver)
	}

	// Reopening after migration completes must keep the sealed rows unchanged and preserve the secrets.
	reloaded, err := OpenStore(context.Background(), reopened.DB(), testSSOKey)
	if err != nil {
		t.Fatalf("second OpenStore: %v", err)
	}
	if raw(t, reopened.DB(), "sso_client_secret") != storedClient || raw(t, reopened.DB(), "sso_hmac_secret") != storedHMAC {
		t.Fatal("migrated rows were resealed on reopen")
	}
	if got2 := reloaded.Load(); got2.ClientSecret != legacyClient || got2.HMACSecret != legacyHMAC {
		t.Fatalf("reloaded legacy secrets mismatch: %+v", got2)
	}

	// Updating another setting while keeping the migrated legacy secret remains possible.
	got.Enabled = false
	if err := reloaded.Save(got); err != nil {
		t.Fatalf("Save keeping migrated legacy secret: %v", err)
	}
}

func TestSaveRejectsControlCharactersInSecrets(t *testing.T) {
	db := sealedDB(t)
	store, err := OpenStore(context.Background(), db, testSSOKey)
	if err != nil {
		t.Fatal(err)
	}
	base := SSOSettings{
		Enabled:      true,
		IssuerURL:    "https://issuer.example",
		ClientID:     "kynotes",
		ClientSecret: plainClient,
		HMACSecret:   plainHMAC,
	}
	if err := store.Save(base); err != nil {
		t.Fatal(err)
	}

	badSecrets := []string{
		sealedPrefix + "forged-ciphertext",
		"secret-with-unit-sep-\x1f-value",
		"secret-with-newline\nvalue-123456",
		"secret-with-nul\x00value-12345678",
		"secret-with-del\x7fvalue-12345678",
		"secret-with-c1\u0085value-12345678",
	}
	for _, bad := range badSecrets {
		in := base
		in.ClientSecret = bad
		if err := store.Save(in); !errors.Is(err, ErrSecretControlChar) {
			t.Fatalf("Save ClientSecret with control char %q: got %v, want ErrSecretControlChar", bad, err)
		}
		in = base
		in.HMACSecret = bad
		if err := store.Save(in); !errors.Is(err, ErrSecretControlChar) {
			t.Fatalf("Save HMACSecret with control char %q: got %v, want ErrSecretControlChar", bad, err)
		}
	}
	if got := NewStore(db, testSSOKey).Load(); got.ClientSecret != plainClient || got.HMACSecret != plainHMAC {
		t.Fatalf("rejected saves modified stored secrets: %+v", got)
	}
}

func TestInvalidOrUnsupportedSealingVersionFailsClosed(t *testing.T) {
	for _, rawVer := range []string{"99", "-1", "bogus"} {
		t.Run(rawVer, func(t *testing.T) {
			db := sealedDB(t)
			put(t, db, sealingVersionKey, rawVer)
			if _, err := OpenStore(context.Background(), db, testSSOKey); err == nil {
				t.Fatalf("expected OpenStore to reject %s=%q", sealingVersionKey, rawVer)
			}
		})
	}
}

func TestReplacementPurgesOldKeyCiphertext(t *testing.T) {
	keyA := strings.Repeat("a", 32)
	keyB := strings.Repeat("b", 32)

	t.Run("sqlite purges old-key ciphertext from DB and WAL", func(t *testing.T) {
		storage.SkipOnPostgres(t, "inspects SQLite database and WAL files on disk")

		path := filepath.Join(t.TempDir(), "rotate.sqlite")
		st, err := storage.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		storeA, err := OpenStore(context.Background(), st.DB(), keyA)
		if err != nil {
			t.Fatalf("OpenStore keyA: %v", err)
		}
		in := SSOSettings{
			Enabled:      true,
			IssuerURL:    "https://issuer.example",
			ClientID:     "kynotes",
			ClientSecret: plainClient,
			HMACSecret:   plainHMAC,
		}
		if err := storeA.Save(in); err != nil {
			t.Fatalf("Save under keyA: %v", err)
		}
		oldClientCT := raw(t, st.DB(), "sso_client_secret")
		oldHMACCT := raw(t, st.DB(), "sso_hmac_secret")
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}

		// Confirm old key-A ciphertexts are physically present on disk before rotation replacement.
		before, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(before, []byte(oldClientCT)) || !bytes.Contains(before, []byte(oldHMACCT)) {
			t.Fatal("expected key-A ciphertexts on disk before replacement")
		}

		// Reopen under rotated key B: old ciphertexts fail AEAD and load as unset.
		reopened, err := storage.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer reopened.Close()

		storeB, err := OpenStore(context.Background(), reopened.DB(), keyB)
		if err != nil {
			t.Fatalf("OpenStore keyB: %v", err)
		}
		if !storeB.RecoveryPending() {
			t.Fatal("expected RecoveryPending=true after opening key-A ciphertexts under keyB")
		}
		if got := storeB.Load(); got.ClientSecret != "" || got.HMACSecret != "" {
			t.Fatalf("expected unset secrets under rotated key, got %+v", got)
		}

		// Re-entering the same active SSO secrets under key B must purge key-A ciphertexts from DB and WAL.
		if err := storeB.Save(in); err != nil {
			t.Fatalf("Save replacement under keyB: %v", err)
		}
		if storeB.RecoveryPending() {
			t.Fatal("expected RecoveryPending=false after replacement purge completed")
		}
		assertMarkersAbsent(t, path, oldClientCT, oldHMACCT)

		got := storeB.Load()
		if got.ClientSecret != plainClient || got.HMACSecret != plainHMAC {
			t.Fatalf("replacement secrets mismatch: %+v", got)
		}
		if !storeB.HMACMatches(raw(t, reopened.DB(), "sso_hmac_secret"), plainHMAC) {
			t.Fatal("HMACMatches failed for replacement secret under keyB")
		}
		var pending int
		if err := reopened.DB().QueryRow(`SELECT count(*) FROM server_settings WHERE key=?`, purgePendingKey).Scan(&pending); err != nil || pending != 0 {
			t.Fatalf("purge pending marker left behind: count=%d err=%v", pending, err)
		}
	})

	t.Run("sqlite blocked checkpoint fails replacement and retry completes purge", func(t *testing.T) {
		storage.SkipOnPostgres(t, "inspects SQLite database and WAL files on disk")

		path := filepath.Join(t.TempDir(), "rotate-blocked.sqlite")
		st, err := storage.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		storeA, err := OpenStore(context.Background(), st.DB(), keyA)
		if err != nil {
			t.Fatal(err)
		}
		in := SSOSettings{
			Enabled:      true,
			IssuerURL:    "https://issuer.example",
			ClientID:     "kynotes",
			ClientSecret: plainClient,
			HMACSecret:   plainHMAC,
		}
		if err := storeA.Save(in); err != nil {
			t.Fatal(err)
		}
		oldClientCT := raw(t, st.DB(), "sso_client_secret")
		oldHMACCT := raw(t, st.DB(), "sso_hmac_secret")
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}

		reopened, err := storage.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer reopened.Close()

		storeB, err := OpenStore(context.Background(), reopened.DB(), keyB)
		if err != nil {
			t.Fatal(err)
		}
		if !storeB.RecoveryPending() {
			t.Fatal("expected RecoveryPending=true")
		}

		// Hold a read transaction to block WAL truncation during replacement save.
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

		if err := storeB.Save(in); err == nil {
			t.Fatal("expected Save replacement to fail while WAL checkpoint is blocked")
		}
		if !storeB.RecoveryPending() {
			t.Fatal("RecoveryPending cleared despite failed purge")
		}
		// Even though the purge failed, the transaction committed; in-memory settings must not lag the DB.
		if got := storeB.Load(); got.ClientSecret != plainClient || got.HMACSecret != plainHMAC || got.IssuerURL != in.IssuerURL {
			t.Fatalf("in-memory cache diverged from committed replacement settings: %+v", got)
		}
		if got := raw(t, reopened.DB(), purgePendingKey); got != "1" {
			t.Fatalf("expected purgePendingKey='1', got %q", got)
		}

		// Release reader; reopening or retrying must finish purging old key-A ciphertexts.
		_ = rtx.Rollback()
		_ = reader.Close()

		recovered, err := OpenStore(context.Background(), reopened.DB(), keyB)
		if err != nil {
			t.Fatalf("OpenStore retry after blocked replacement purge: %v", err)
		}
		if recovered.RecoveryPending() {
			t.Fatal("expected RecoveryPending=false after recovery open")
		}
		assertMarkersAbsent(t, path, oldClientCT, oldHMACCT)
		if got := recovered.Load(); got.ClientSecret != plainClient || got.HMACSecret != plainHMAC {
			t.Fatalf("recovered secrets mismatch: %+v", got)
		}
	})

	t.Run("postgres VACUUM FULL rewrites table on replacement", func(t *testing.T) {
		if !storage.OnPostgresTest() {
			t.Skip("PostgreSQL only: verifies VACUUM FULL rewrites server_settings relfilenode on replacement")
		}
		db := sealedDB(t)
		storeA, err := OpenStore(context.Background(), db, keyA)
		if err != nil {
			t.Fatalf("OpenStore keyA: %v", err)
		}
		in := SSOSettings{
			Enabled:      true,
			IssuerURL:    "https://issuer.example",
			ClientID:     "kynotes",
			ClientSecret: plainClient,
			HMACSecret:   plainHMAC,
		}
		if err := storeA.Save(in); err != nil {
			t.Fatalf("Save under keyA: %v", err)
		}
		var beforeNode int64
		if err := db.QueryRow(`SELECT relfilenode FROM pg_class WHERE oid = 'server_settings'::regclass`).Scan(&beforeNode); err != nil {
			t.Fatal(err)
		}
		storeB, err := OpenStore(context.Background(), db, keyB)
		if err != nil {
			t.Fatalf("OpenStore keyB: %v", err)
		}
		if err := storeB.Save(in); err != nil {
			t.Fatalf("Save replacement under keyB: %v", err)
		}
		var afterNode int64
		if err := db.QueryRow(`SELECT relfilenode FROM pg_class WHERE oid = 'server_settings'::regclass`).Scan(&afterNode); err != nil {
			t.Fatal(err)
		}
		if afterNode == beforeNode {
			t.Fatalf("expected VACUUM FULL server_settings to allocate a new relfilenode on replacement (stayed %d)", afterNode)
		}
	})
}
