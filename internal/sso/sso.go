package sso

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/Busnes-app/ky-primitives/oidcverify"
	"github.com/Busnes-app/ky-primitives/recoveryclient"
	"github.com/Busnes-app/ky-primitives/syncauth"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

// SSOSettings holds the OpenID Connect and KySignOn sync configuration.
type SSOSettings struct {
	Enabled       bool   `json:"enabled"`
	IssuerURL     string `json:"issuerUrl"`
	ClientID      string `json:"clientId"`
	ClientSecret  string `json:"clientSecret,omitempty"`
	RedirectURI   string `json:"redirectUri,omitempty"`
	AutoProvision bool   `json:"autoProvision"`
	HMACSecret    string `json:"hmacSecret,omitempty"`
}

// Store holds either persisted single-mode settings or a fixed, app-validated deployment snapshot.
type Store struct {
	mu                 sync.RWMutex
	discoveryMu        sync.Mutex
	logoutDiscoveryAt  time.Time
	logoutDiscoveryKey string
	startDiscoveryMu   sync.Mutex
	startAuthorizeURL  string
	startDiscoveryTill time.Time
	db                 *sql.DB
	key                []byte
	cached             SSOSettings
	recoveryPending    bool
	fixed              bool
	verifier           *oidcverify.Verifier
}

// NewStore initializes the mutable settings store backed by the database. key is the
// deployment's server salt key; the client and directory secrets are sealed under it.
// Production startup should use OpenStore so migration failures abort startup.
func NewStore(db *sql.DB, key string) *Store {
	s := &Store{db: db, key: []byte(key)}
	_ = s.Reload()
	return s
}

// OpenStore migrates any legacy plaintext SSO secrets (purging their previous bytes from
// SQLite via secure_delete, WAL checkpoint TRUNCATE, and VACUUM, or running VACUUM FULL
// on server_settings in PostgreSQL) and loads the current settings. Callers must abort
// startup if OpenStore returns an error.
func OpenStore(ctx context.Context, db *sql.DB, key string) (*Store, error) {
	s := &Store{db: db, key: []byte(key)}
	if err := s.reload(ctx); err != nil {
		return nil, err
	}
	return s, nil
}

// sealedPrefix marks a sealed server_settings value. New secrets containing control
// characters are rejected at input, and sealingVersionKey records when one-time legacy
// migration and plaintext purge have completed; before that marker is written, a row
// starting with sealedPrefix that does not open under the deployment key is migrated as
// legacy plaintext. After the marker is written, any unsealed value is rejected.
const (
	sealedPrefix      = "\x1fsealed:v1:"
	purgePendingKey   = "sso_secrets_purge_pending"
	sealingVersionKey = "sso_secrets_sealing_version"
	sealingVersion    = 1
)

var (
	// ErrUnsealedSecret reports an unsealed SSO secret found after migration completed.
	ErrUnsealedSecret = errors.New("sso: unsealed secret after migration")
	// ErrSecretControlChar refuses a new SSO secret containing Unicode control characters.
	ErrSecretControlChar = errors.New("sso: secret must not contain control characters")
)

// HasControlChar reports whether s contains any Unicode control character.
func HasControlChar(s string) bool {
	return strings.ContainsFunc(s, unicode.IsControl)
}

var secretKeys = []string{"sso_client_secret", "sso_hmac_secret"}

// sealer binds a value to its server_settings row: the row key is part of the HKDF label,
// so a blob copied to another row does not open.
func (s *Store) sealer(rowKey string) (recoveryclient.Sealer, error) {
	return recoveryclient.NewAESGCMSealer(s.key, "kynotes-server:server_settings.value:"+rowKey)
}

func (s *Store) seal(rowKey, plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	sl, err := s.sealer(rowKey)
	if err != nil {
		return "", err
	}
	enc, err := sl.Seal([]byte(plain))
	if err != nil {
		return "", err
	}
	return sealedPrefix + enc, nil
}

// open returns the secret in a stored value. legacy reports an unsealed row to upgrade.
func (s *Store) open(rowKey, stored string) (plain string, legacy bool, err error) {
	if stored == "" {
		return "", false, nil
	}
	enc, ok := strings.CutPrefix(stored, sealedPrefix)
	if !ok {
		return stored, true, nil
	}
	sl, err := s.sealer(rowKey)
	if err != nil {
		return "", false, err
	}
	b, err := sl.Open(enc)
	return string(b), false, err
}

// HMACMatches reports whether a stored sso_hmac_secret value holds secret. The sealed form is
// randomised, so the commit-time check compares in Go rather than in SQL.
func (s *Store) HMACMatches(stored, secret string) bool {
	plain, legacy, err := s.open("sso_hmac_secret", stored)
	return err == nil && !legacy && secret != "" && subtle.ConstantTimeCompare([]byte(plain), []byte(secret)) == 1
}

type rowQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func readSealingVersion(ctx context.Context, q rowQuerier) (int, error) {
	var raw string
	err := q.QueryRowContext(ctx, `SELECT value FROM server_settings WHERE key=?`, sealingVersionKey).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && raw == "") {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v < 0 {
		return 0, fmt.Errorf("sso: invalid %s %q", sealingVersionKey, raw)
	}
	return v, nil
}

func markSealingVersionTx(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO server_settings(key, value, updated_at) VALUES(?, ?, '') ON CONFLICT(key) DO UPDATE SET value=excluded.value`, sealingVersionKey, strconv.Itoa(sealingVersion))
	return err
}

func (s *Store) sealLegacyTx(ctx context.Context, tx *sql.Tx) (migrated, pending bool, err error) {
	ver, err := readSealingVersion(ctx, tx)
	if err != nil {
		return false, false, err
	}
	if ver > sealingVersion {
		return false, false, fmt.Errorf("sso: unsupported %s %d", sealingVersionKey, ver)
	}

	var marker string
	err = tx.QueryRowContext(ctx, `SELECT value FROM server_settings WHERE key=?`, purgePendingKey).Scan(&marker)
	if err == nil && marker != "" {
		pending = true
	} else if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, false, err
	}

	if ver == sealingVersion {
		return false, pending, nil
	}

	for _, key := range secretKeys {
		var stored string
		err := tx.QueryRowContext(ctx, `SELECT value FROM server_settings WHERE key=?`, key).Scan(&stored)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return false, false, err
		}
		if stored == "" {
			continue
		}
		// Before migration completes, decrypt-or-migrate: keep only values that genuinely open
		// under this deployment's key and row binding; seal everything else, including legacy
		// plaintext that happens to begin with sealedPrefix.
		if enc, ok := strings.CutPrefix(stored, sealedPrefix); ok {
			sl, err := s.sealer(key)
			if err != nil {
				return false, false, fmt.Errorf("sso: seal %s: %w", key, err)
			}
			if _, err := sl.Open(enc); err == nil {
				continue
			}
		}
		sealed, err := s.seal(key, stored)
		if err != nil {
			return false, false, fmt.Errorf("sso: seal %s: %w", key, err)
		}
		res, err := tx.ExecContext(ctx, `UPDATE server_settings SET value=? WHERE key=? AND value=?`, sealed, key, stored)
		if err != nil {
			return false, false, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return false, false, err
		}
		if n != 1 {
			return false, false, fmt.Errorf("sso: concurrent update while sealing %s", key)
		}
		migrated = true
	}

	if migrated {
		if _, err := tx.ExecContext(ctx, `INSERT INTO server_settings(key, value, updated_at) VALUES(?, '1', '') ON CONFLICT(key) DO UPDATE SET value=excluded.value`, purgePendingKey); err != nil {
			return false, false, err
		}
	} else if !pending {
		if err := markSealingVersionTx(ctx, tx); err != nil {
			return false, false, err
		}
	}
	return migrated, pending, nil
}

func checkpointWAL(ctx context.Context, conn *sql.Conn) error {
	var busy, logFrames, checkpointed int
	if err := conn.QueryRowContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &logFrames, &checkpointed); err != nil {
		return fmt.Errorf("sso: WAL checkpoint: %w", err)
	}
	if busy != 0 || (logFrames >= 0 && checkpointed < logFrames) {
		return fmt.Errorf("sso: incomplete WAL checkpoint (busy=%d, log=%d, checkpointed=%d)", busy, logFrames, checkpointed)
	}
	return nil
}

func enableSecureDelete(ctx context.Context, conn *sql.Conn) error {
	var secureDelete int
	if err := conn.QueryRowContext(ctx, `PRAGMA secure_delete = ON`).Scan(&secureDelete); err != nil {
		return fmt.Errorf("sso: enable SQLite secure_delete: %w", err)
	}
	if secureDelete == 0 {
		return errors.New("sso: SQLite secure_delete remained disabled")
	}
	return nil
}

// finishPurgeSQLite checkpoints secure-deleted pages, truncates WAL frames, VACUUMs
// the database to remove freelist/slack remnants, truncates the WAL again, atomically
// clears purgePendingKey (and optionally marks sealingVersion), and truncates once more.
func finishPurgeSQLite(ctx context.Context, conn *sql.Conn, setVersion bool) error {
	if err := checkpointWAL(ctx, conn); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, `VACUUM`); err != nil {
		return err
	}
	if err := checkpointWAL(ctx, conn); err != nil {
		return err
	}
	doneTx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer doneTx.Rollback()
	if _, err := doneTx.ExecContext(ctx, `DELETE FROM server_settings WHERE key=?`, purgePendingKey); err != nil {
		return err
	}
	if setVersion {
		if err := markSealingVersionTx(ctx, doneTx); err != nil {
			return err
		}
	}
	if err := doneTx.Commit(); err != nil {
		return err
	}
	return checkpointWAL(ctx, conn)
}

func (s *Store) finishPurgePostgres(ctx context.Context, setVersion bool) error {
	if _, err := s.db.ExecContext(storage.AtomicWrite(ctx), `VACUUM FULL server_settings`); err != nil {
		return fmt.Errorf("sso: vacuum server_settings: %w", err)
	}
	doneTx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer doneTx.Rollback()
	if _, err := doneTx.ExecContext(ctx, `DELETE FROM server_settings WHERE key=?`, purgePendingKey); err != nil {
		return err
	}
	if setVersion {
		if err := markSealingVersionTx(ctx, doneTx); err != nil {
			return err
		}
	}
	return doneTx.Commit()
}

func (s *Store) migrateLegacySQLite(ctx context.Context) error {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()

	if err := enableSecureDelete(ctx, conn); err != nil {
		return err
	}

	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	migrated, pending, err := s.sealLegacyTx(ctx, tx)
	if err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if !migrated && !pending {
		return nil
	}
	return finishPurgeSQLite(ctx, conn, true)
}

// migrateLegacyPostgres seals legacy plaintext rows transactionally and runs VACUUM FULL
// on server_settings to rewrite the table without dead plaintext tuples.
// Residual on PostgreSQL: unlinked relation blocks on disk, WAL segments/archives, and
// pre-migration backups can still hold pre-migration bytes until overwritten, rotated,
// or expired. Multi-tenant PostgreSQL replicas use env-fixed SSO settings via
// NewFixedStore and do not persist SSO secrets in server_settings.
func (s *Store) migrateLegacyPostgres(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	migrated, pending, err := s.sealLegacyTx(ctx, tx)
	if err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if !migrated && !pending {
		return nil
	}
	return s.finishPurgePostgres(ctx, true)
}

func (s *Store) migrateLegacySecrets(ctx context.Context) error {
	if s.db == nil || s.fixed {
		return nil
	}
	ver, err := readSealingVersion(ctx, s.db)
	if err != nil {
		return err
	}
	if ver > sealingVersion {
		return fmt.Errorf("sso: unsupported %s %d", sealingVersionKey, ver)
	}
	if ver == sealingVersion {
		pending, err := s.readSetting(ctx, purgePendingKey)
		if err != nil {
			return err
		}
		if pending == "" {
			return nil
		}
	}
	if storage.IsPostgres(s.db) {
		return s.migrateLegacyPostgres(ctx)
	}
	return s.migrateLegacySQLite(ctx)
}

func (s *Store) readSetting(ctx context.Context, key string) (string, error) {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM server_settings WHERE key=?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

// readSecret loads one sealed row after migrateLegacySecrets has already sealed and
// purged any legacy plaintext rows. A ciphertext that fails AEAD authentication loads
// as unset with unreadable=true so replacement purges the stale ciphertext from storage.
func (s *Store) readSecret(ctx context.Context, rowKey string) (plain string, unreadable bool, err error) {
	stored, err := s.readSetting(ctx, rowKey)
	if err != nil {
		return "", false, err
	}
	plain, legacy, err := s.open(rowKey, stored)
	if err != nil {
		return "", true, nil
	}
	if legacy {
		return "", false, fmt.Errorf("%w: %s", ErrUnsealedSecret, rowKey)
	}
	return plain, false, nil
}

// RecoveryPending reports whether a stored sealed secret failed authentication (for
// example after server_salt_key rotation) and awaits a purging replacement save.
func (s *Store) RecoveryPending() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.recoveryPending
}

func (s *Store) needsReplacementPurge(ctx context.Context) (bool, error) {
	if s.recoveryPending {
		return true, nil
	}
	pending, err := s.readSetting(ctx, purgePendingKey)
	if err != nil {
		return false, err
	}
	if pending != "" {
		return true, nil
	}
	for _, key := range secretKeys {
		stored, err := s.readSetting(ctx, key)
		if err != nil {
			return false, err
		}
		if stored == "" {
			continue
		}
		if _, legacy, err := s.open(key, stored); err != nil || legacy {
			return true, nil
		}
	}
	return false, nil
}

// NewFixedStore holds validated environment settings without a database handle. Shared login
// transactions remain in the route's database; no client/directory secret is persisted here.
func NewFixedStore(settings SSOSettings) *Store {
	return &Store{cached: settings, fixed: true}
}

// Fixed reports whether configuration can change during this process. Only the fixed
// constructor sets it; ordinary database-backed stores retain their commit-time SQL checks.
func (s *Store) Fixed() bool { return s.fixed }

var ErrFixedSettings = errors.New("sso: deployment settings are fixed")

// Reload re-reads persisted settings; fixed and legacy in-memory snapshots stay unchanged.
func (s *Store) Reload() error {
	return s.reload(context.Background())
}

func (s *Store) reload(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.db == nil || s.fixed {
		return nil
	}
	if err := s.migrateLegacySecrets(ctx); err != nil {
		return err
	}

	enabledStr, err := s.readSetting(ctx, "sso_enabled")
	if err != nil {
		return err
	}
	issuerURL, err := s.readSetting(ctx, "sso_issuer_url")
	if err != nil {
		return err
	}
	clientID, err := s.readSetting(ctx, "sso_client_id")
	if err != nil {
		return err
	}
	clientSecret, clientUnreadable, err := s.readSecret(ctx, "sso_client_secret")
	if err != nil {
		return err
	}
	redirectURI, err := s.readSetting(ctx, "sso_redirect_uri")
	if err != nil {
		return err
	}
	autoProvStr, err := s.readSetting(ctx, "sso_auto_provision")
	if err != nil {
		return err
	}
	hmacSecret, hmacUnreadable, err := s.readSecret(ctx, "sso_hmac_secret")
	if err != nil {
		return err
	}

	s.cached = SSOSettings{
		Enabled:       enabledStr == "true" || enabledStr == "1",
		IssuerURL:     issuerURL,
		ClientID:      clientID,
		ClientSecret:  clientSecret,
		RedirectURI:   redirectURI,
		AutoProvision: autoProvStr == "" || autoProvStr == "true" || autoProvStr == "1",
		HMACSecret:    hmacSecret,
	}
	s.recoveryPending = clientUnreadable || hmacUnreadable
	return nil
}

// Load returns the current SSOSettings.
func (s *Store) Load() SSOSettings {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cached
}

// ErrShortDirectorySecret refuses a new directory HMAC secret below syncauth's floor. A stored
// one is never rewritten; syncauth refuses it on every webhook.
var ErrShortDirectorySecret = fmt.Errorf("sso: directory HMAC secret must be at least %d bytes", syncauth.MinKeyBytes)

// Save persists new SSOSettings to the database.
func (s *Store) Save(settings SSOSettings) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.fixed {
		return ErrFixedSettings
	}

	if settings.ClientSecret != "" && settings.ClientSecret != s.cached.ClientSecret && HasControlChar(settings.ClientSecret) {
		return ErrSecretControlChar
	}
	if settings.HMACSecret != "" && settings.HMACSecret != s.cached.HMACSecret && HasControlChar(settings.HMACSecret) {
		return ErrSecretControlChar
	}
	if settings.HMACSecret != "" && settings.HMACSecret != s.cached.HMACSecret && len(settings.HMACSecret) < syncauth.MinKeyBytes {
		return ErrShortDirectorySecret
	}

	if s.db == nil {
		s.cached = settings
		return nil
	}

	enabledVal := "false"
	if settings.Enabled {
		enabledVal = "true"
	}
	autoProvVal := "false"
	if settings.AutoProvision {
		autoProvVal = "true"
	}

	sealedClient, err := s.seal("sso_client_secret", settings.ClientSecret)
	if err != nil {
		return err
	}
	sealedHMAC, err := s.seal("sso_hmac_secret", settings.HMACSecret)
	if err != nil {
		return err
	}

	ctx := context.Background()
	purge, err := s.needsReplacementPurge(ctx)
	if err != nil {
		return err
	}
	isPG := storage.IsPostgres(s.db)

	now := time.Now().UTC().Format(time.RFC3339)
	writeTx := func(tx *sql.Tx) error {
		upsert := func(key, value string) error {
			_, err := tx.ExecContext(ctx, `INSERT INTO server_settings(key, value, updated_at) VALUES(?, ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at`, key, value, now)
			return err
		}
		if err := upsert("sso_enabled", enabledVal); err != nil {
			return err
		}
		if err := upsert("sso_issuer_url", settings.IssuerURL); err != nil {
			return err
		}
		if err := upsert("sso_client_id", settings.ClientID); err != nil {
			return err
		}
		if err := upsert("sso_client_secret", sealedClient); err != nil {
			return err
		}
		if err := upsert("sso_redirect_uri", settings.RedirectURI); err != nil {
			return err
		}
		if err := upsert("sso_auto_provision", autoProvVal); err != nil {
			return err
		}
		if err := upsert("sso_hmac_secret", sealedHMAC); err != nil {
			return err
		}
		if purge {
			if err := upsert(purgePendingKey, "1"); err != nil {
				return err
			}
		}
		if settings.IssuerURL != s.cached.IssuerURL || settings.ClientID != s.cached.ClientID || !settings.Enabled {
			if err := storage.RevokeSSOCredentialsTx(tx, now); err != nil {
				return err
			}
			if err := storage.RecordAuditOutcomeTx(tx, "", "auth.sso_configuration", "", "", "success", "configuration_changed", ""); err != nil {
				return err
			}
		}
		return tx.Commit()
	}

	if purge && !isPG {
		conn, err := s.db.Conn(ctx)
		if err != nil {
			return err
		}
		defer conn.Close()
		if err := enableSecureDelete(ctx, conn); err != nil {
			return err
		}
		tx, err := conn.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if err := writeTx(tx); err != nil {
			return err
		}
		// Settings and SSO credential revocations have already committed; keep the in-memory
		// cache in sync with the database while leaving recoveryPending true until purge succeeds.
		s.cached = settings
		if err := finishPurgeSQLite(ctx, conn, false); err != nil {
			return err
		}
	} else {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if err := writeTx(tx); err != nil {
			return err
		}
		s.cached = settings
		if purge {
			if err := s.finishPurgePostgres(ctx, false); err != nil {
				return err
			}
		}
	}

	s.recoveryPending = false
	return nil
}

// DiscoveryDoc represents the OpenID Provider Configuration document.
type DiscoveryDoc struct {
	Issuer                            string `json:"issuer"`
	AuthorizationEndpoint             string `json:"authorization_endpoint"`
	TokenEndpoint                     string `json:"token_endpoint"`
	UserinfoEndpoint                  string `json:"userinfo_endpoint"`
	JWKSURI                           string `json:"jwks_uri"`
	BackchannelLogoutSessionSupported bool   `json:"backchannel_logout_session_supported"`
}

// ErrIssuerUnavailable marks a discovery failure worth retrying: transport, 5xx or 429.
var ErrIssuerUnavailable = errors.New("issuer unavailable")

// DiscoverEndpoints fetches the OpenID configuration from the issuer URL.
func DiscoverEndpoints(ctx context.Context, issuerURL string) (*DiscoveryDoc, error) {
	if err := requireHTTPS(issuerURL); err != nil {
		return nil, err
	}
	wellKnown := strings.TrimRight(issuerURL, "/") + "/.well-known/openid-configuration"

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, wellKnown, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create discovery request: %w", err)
	}

	client := oidcClient()
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: discovery request failed: %w", ErrIssuerUnavailable, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests {
		return nil, fmt.Errorf("%w: discovery returned HTTP %d", ErrIssuerUnavailable, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("discovery returned HTTP %d", resp.StatusCode)
	}

	var doc DiscoveryDoc
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&doc); err != nil {
		return nil, fmt.Errorf("failed to decode discovery document: %w", err)
	}

	if doc.Issuer != issuerURL {
		return nil, errors.New("OIDC discovery issuer mismatch")
	}
	for _, endpoint := range []string{doc.AuthorizationEndpoint, doc.TokenEndpoint, doc.JWKSURI} {
		if err := requireHTTPS(endpoint); err != nil {
			return nil, err
		}
	}
	return &doc, nil
}

// LoginAuthorizationEndpoint caches only the start redirect of a fixed replica.
// Callback and logout discovery must not rely on the cached redirect endpoint.
func (s *Store) LoginAuthorizationEndpoint(ctx context.Context, issuer string) (string, error) {
	if !s.fixed || issuer != s.cached.IssuerURL {
		doc, err := DiscoverEndpoints(ctx, issuer)
		if err != nil {
			return "", err
		}
		return doc.AuthorizationEndpoint, nil
	}

	s.startDiscoveryMu.Lock()
	defer s.startDiscoveryMu.Unlock()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if time.Now().Before(s.startDiscoveryTill) {
		return s.startAuthorizeURL, nil
	}
	doc, err := DiscoverEndpoints(ctx, issuer)
	if err != nil {
		return "", err
	}
	s.startAuthorizeURL = doc.AuthorizationEndpoint
	s.startDiscoveryTill = time.Now().Add(time.Minute)
	return s.startAuthorizeURL, nil
}

// GeneratePKCE creates a code_verifier and code_challenge (S256).
func GeneratePKCE() (verifier, challenge string, err error) {
	b := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", "", err
	}
	verifier = base64.RawURLEncoding.EncodeToString(b)
	h := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(h[:])
	return verifier, challenge, nil
}

// GenerateState generates a random 16-byte hex state parameter.
func GenerateState() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// TokenResponse represents the token response from the authorization server.
type TokenResponse struct {
	AccessToken string `json:"access_token"`
	IDToken     string `json:"id_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
}

// ErrCodeExpired: the issuer answered invalid_grant, so the one-use code expired or was spent.
var ErrCodeExpired = errors.New("authorization code expired or invalid")

// ExchangeCode exchanges an authorization code for tokens.
func ExchangeCode(ctx context.Context, tokenEndpoint, clientID, clientSecret, code, redirectURI, codeVerifier string) (*TokenResponse, error) {
	if err := requireHTTPS(tokenEndpoint); err != nil {
		return nil, err
	}
	data := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"client_id":     {clientID},
		"code_verifier": {codeVerifier},
	}
	if clientSecret != "" {
		data.Set("client_secret", clientSecret)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenEndpoint, strings.NewReader(data.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	client := oidcClient()
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		var refusal struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(bodyBytes, &refusal) == nil && refusal.Error == "invalid_grant" {
			return nil, fmt.Errorf("token exchange failed (%d): %w", resp.StatusCode, ErrCodeExpired)
		}
		return nil, fmt.Errorf("token exchange failed (%d)", resp.StatusCode)
	}

	var tok TokenResponse
	if err := json.Unmarshal(bodyBytes, &tok); err != nil {
		return nil, fmt.Errorf("failed to parse token response: %w", err)
	}

	return &tok, nil
}

// Claims represents standard OpenID Connect claims.
type Claims struct {
	AuthTime      time.Time
	Assurance     string
	Methods       []string
	Subject       string    `json:"sub"`
	SessionID     string    `json:"sid"`
	IssuedAt      time.Time `json:"-"`
	ValidUntil    time.Time `json:"-"`
	Email         string    `json:"email"`
	EmailVerified bool      `json:"email_verified"`
	Name          string    `json:"name"`
	Username      string    `json:"preferred_username"`
	AppAdmin      bool      `json:"-"`
	// Tenancy (T "Tokens"): the account's org, and true only while the org is being deleted and
	// the token admits export alone. Read from the verified token only.
	OrgID      string `json:"-"`
	ExportOnly bool   `json:"-"`
	// Keyring is the keyring_handoff claim, present only on a token for an authorization that carried
	// keyring_pk. Delivered is KyIdentity's own verdict that the browser got the subkey; never a browser's.
	Keyring *KeyringClaim `json:"-"`
}

// KeyringClaim is the keyring_handoff ID-token claim.
type KeyringClaim struct {
	OrgID          string `json:"org_id"`
	KeyringVersion string `json:"keyring_version"`
	KeyVersion     int64  `json:"key_version"`
	Delivered      bool   `json:"delivered"`
}

// VerifyClaims accepts identity only from a signed ID token bound to this login.
func (s *Store) VerifyClaims(ctx context.Context, settings SSOSettings, doc *DiscoveryDoc, idToken, nonce string) (*Claims, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// The verifier shares its JWKS cache with logout; callers cannot abort a
	// cache fill and consume its refresh cooldown without reaching the issuer.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()

	s.mu.Lock()
	v := s.verifier
	if v == nil || v.Issuer != settings.IssuerURL || v.Audience != settings.ClientID || v.JWKSURL != doc.JWKSURI {
		v = &oidcverify.Verifier{Issuer: settings.IssuerURL, Audience: settings.ClientID, JWKSURL: doc.JWKSURI, HTTPClient: oidcClient()}
		s.verifier = v
	}
	s.mu.Unlock()
	if nonce == "" || settings.ClientID == "" {
		return nil, errors.New("missing OIDC login binding")
	}
	verified, err := v.VerifyWithNonce(ctx, idToken, nonce)
	if err != nil {
		return nil, err
	}
	claims := &Claims{Subject: verified.Subject, IssuedAt: verified.IssuedAt, ValidUntil: verified.ExpiresAt.Add(time.Minute), Email: verified.String("email"), Name: verified.String("name"), Username: verified.String("preferred_username")}
	claims.AppAdmin = HasAdminRole(verified.Raw["roles"])
	claims.OrgID = verified.String("org_id")
	_ = json.Unmarshal(verified.Raw["export_only"], &claims.ExportOnly) // anything but JSON true is false
	var keyring KeyringClaim
	if json.Unmarshal(verified.Raw["keyring_handoff"], &keyring) == nil && keyring.OrgID != "" {
		claims.Keyring = &keyring // a malformed claim is no claim: delivered stays false
	}
	var authTime int64
	if json.Unmarshal(verified.Raw["auth_time"], &authTime) == nil && authTime > 0 {
		claims.AuthTime = time.Unix(authTime, 0)
	}
	_ = json.Unmarshal(verified.Raw["acr"], &claims.Assurance)
	var methods []string
	if json.Unmarshal(verified.Raw["amr"], &methods) == nil {
		claims.Methods = methods
	}
	if verified.IssuedAt.IsZero() {
		return nil, errors.New("missing ID token issuance time")
	}
	if raw, present := verified.Raw["sid"]; present {
		if err := json.Unmarshal(raw, &claims.SessionID); err != nil || claims.SessionID == "" {
			return nil, errors.New("invalid ID token session")
		}
	}
	if doc.BackchannelLogoutSessionSupported && claims.SessionID == "" {
		return nil, errors.New("missing ID token session")
	}
	if raw := verified.Raw["email_verified"]; raw != nil {
		_ = json.Unmarshal(raw, &claims.EmailVerified)
	}
	if claims.Username == "" {
		claims.Username = claims.Subject
	}
	return claims, nil
}

// VerifyLogout uses the login verifier and retries key failures against current
// discovery. Refreshes are bounded per issuer/client, including failed fetches.
func (s *Store) VerifyLogout(ctx context.Context, settings SSOSettings, token string) (oidcverify.LogoutClaims, error) {
	if err := ctx.Err(); err != nil {
		return oidcverify.LogoutClaims{}, err
	}
	// Bound shared discovery/JWKS work independently of caller disconnects.
	// The HTTP handler still uses the original context for the revocation commit.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()

	if settings.IssuerURL == "" || settings.ClientID == "" {
		return oidcverify.LogoutClaims{}, errors.New("SSO logout is not configured")
	}
	v, err := s.logoutVerifier(ctx, settings, false)
	if err != nil {
		return oidcverify.LogoutClaims{}, err
	}
	claims, err := v.VerifyLogout(ctx, token)
	if !errors.Is(err, oidcverify.ErrUnknownKey) && !errors.Is(err, oidcverify.ErrJWKS) && !errors.Is(err, oidcverify.ErrSignature) {
		return claims, err
	}
	refreshed, refreshErr := s.logoutVerifier(ctx, settings, true)
	if refreshErr != nil || refreshed == v {
		return claims, err
	}
	return refreshed.VerifyLogout(ctx, token)
}

func (s *Store) logoutVerifier(ctx context.Context, settings SSOSettings, refresh bool) (*oidcverify.Verifier, error) {
	// Never hold the settings mutex across network work.
	s.discoveryMu.Lock()
	defer s.discoveryMu.Unlock()
	// A request that exhausted its own budget waiting did not attempt discovery.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	v := s.verifier
	s.mu.RUnlock()
	matches := v != nil && v.Issuer == settings.IssuerURL && v.Audience == settings.ClientID
	if matches && !refresh {
		return v, nil
	}
	key := settings.IssuerURL + "\x00" + settings.ClientID
	if s.logoutDiscoveryKey == key && time.Since(s.logoutDiscoveryAt) < time.Minute {
		if matches {
			return v, nil
		}
		return nil, errors.New("SSO discovery temporarily unavailable")
	}
	s.logoutDiscoveryKey, s.logoutDiscoveryAt = key, time.Now()
	doc, err := DiscoverEndpoints(ctx, settings.IssuerURL)
	if err != nil {
		if matches {
			return v, nil
		}
		return nil, err
	}
	if !matches || v.JWKSURL != doc.JWKSURI {
		v = &oidcverify.Verifier{Issuer: settings.IssuerURL, Audience: settings.ClientID, JWKSURL: doc.JWKSURI, HTTPClient: oidcClient()}
		s.mu.Lock()
		s.verifier = v
		s.mu.Unlock()
	}
	return v, nil
}

// SuiteEmailDomains reads app-wide policy from the configured KyIdentity issuer.
func (settings SSOSettings) SuiteEmailDomains(ctx context.Context) []string {
	if settings.ClientID == "" || settings.ClientSecret == "" || requireHTTPS(settings.IssuerURL) != nil {
		return nil
	}
	issuer, err := url.Parse(settings.IssuerURL)
	if err != nil || issuer.RawQuery != "" || issuer.ForceQuery {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, issuer.JoinPath("api/suite/email-domains").String(), nil)
	if err != nil {
		return nil
	}
	req.SetBasicAuth(settings.ClientID, settings.ClientSecret)
	resp, err := oidcClient().Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	const limit = 16 << 10
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	var answer struct{ Domains []string }
	if err != nil || resp.StatusCode != http.StatusOK || len(raw) > limit || json.Unmarshal(raw, &answer) != nil || len(answer.Domains) > 50 {
		return nil
	}
	return answer.Domains
}

func oidcClient() *http.Client {
	return &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("OIDC redirects refused") }}
}

func requireHTTPS(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" {
		return errors.New("OIDC endpoint must be HTTPS without credentials or fragment")
	}
	return nil
}

// SystemPairingRequest represents the registration payload sent to KySignOn.
type SystemPairingRequest struct {
	PairingToken string `json:"pairingToken"`
	SystemName   string `json:"systemName"`
	SystemType   string `json:"systemType"`
	CallbackURL  string `json:"callbackUrl"`
}

// SystemPairingResponse represents KySignOn's response to pairing registration.
type SystemPairingResponse struct {
	SystemID   string `json:"systemId"`
	HMACSecret string `json:"hmacSecret"`
	Status     string `json:"status"`
}

// PairWithKySignOn redeems a 90s pairing token against KySignOn to automatically obtain credentials.
func PairWithKySignOn(ctx context.Context, issuerURL, pairingToken, callbackURL string) (*SystemPairingResponse, error) {
	// The answer carries the directory HMAC secret.
	if err := requireHTTPS(issuerURL); err != nil {
		return nil, err
	}
	issuerURL = strings.TrimRight(issuerURL, "/")
	registerURL := issuerURL + "/api/systems/register"

	payload := SystemPairingRequest{
		PairingToken: pairingToken,
		SystemName:   "KyNotes",
		SystemType:   "kynotes",
		CallbackURL:  callbackURL,
	}

	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, registerURL, bytes.NewReader(payloadBytes))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	client := oidcClient()
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("pairing request failed: %w", err)
	}
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, PairingRefusedError{Status: resp.StatusCode}
	}

	var pairResp SystemPairingResponse
	if err := json.Unmarshal(bodyBytes, &pairResp); err != nil {
		return nil, fmt.Errorf("failed to parse pairing response: %w", err)
	}

	return &pairResp, nil
}

// PairingRefusedError: KySignOn answered the pairing with a non-200 status. Its body is never
// carried: whatever the named issuer answers must not reach the caller.
type PairingRefusedError struct{ Status int }

func (e PairingRefusedError) Error() string {
	return fmt.Sprintf("pairing refused: status %d", e.Status)
}

// AdminAppRole cannot be confused with the sender's legacy global admin/user roles.
const AdminAppRole = "kynotes.admin"

// HasAdminRole recognizes only the exact product role, in string or SCIM form.
// Unrelated or unfamiliar role data never prevents login or offboarding.
func HasAdminRole(raw json.RawMessage) bool {
	var entries []json.RawMessage
	if json.Unmarshal(raw, &entries) != nil {
		return false
	}
	for _, entry := range entries {
		var name string
		if json.Unmarshal(entry, &name) != nil {
			var role struct {
				Value string `json:"value"`
			}
			if json.Unmarshal(entry, &role) != nil {
				continue
			}
			name = role.Value
		}
		if name == AdminAppRole {
			return true
		}
	}
	return false
}

// FreshProof validates actual authentication evidence, never token issuance as a substitute.
func (c Claims) FreshProof(start, now time.Time) bool {
	if c.AuthTime.IsZero() || c.AuthTime.Before(start) || c.AuthTime.After(now) || c.AuthTime.After(c.IssuedAt) {
		return false
	}
	pwd, mfa, factor := false, false, false
	for _, method := range c.Methods {
		switch method {
		case "pwd":
			pwd = true
		case "mfa":
			mfa = true
		case "otp", "urn:kysignon:amr:push", "urn:kysignon:amr:webauthn":
			factor = true
		case "urn:kysignon:amr:recovery":
			return false
		}
	}
	return pwd && (c.Assurance == "urn:kysignon:acr:password" || c.Assurance == "urn:kysignon:acr:mfa" && mfa && factor)
}
