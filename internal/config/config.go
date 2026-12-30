package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Busnes-app/ky-primitives/keyfile"
	"github.com/Busnes-app/ky-primitives/netallow"
	"github.com/Busnes-app/ky-primitives/offsite"
	"gopkg.in/yaml.v3"

	"github.com/Busnes-app/kynotes-server/internal/blobstore"
)

type Config struct {
	Server    Server    `yaml:"server"`
	DataDir   string    `yaml:"data_dir"`
	Secrets   Secrets   `yaml:"secrets"`
	Limits    Limits    `yaml:"limits"`
	GC        GC        `yaml:"gc"`
	Audit     Audit     `yaml:"audit"`
	RateLimit RateLimit `yaml:"ratelimit"`
	Log       Log       `yaml:"log"`
	Backup    Backup    `yaml:"backup"`
}
type Server struct {
	Bind               string   `yaml:"bind"`
	BehindProxy        bool     `yaml:"behind_proxy"`
	TrustedProxies     []string `yaml:"trusted_proxies"`
	ReadHeaderTimeout  string   `yaml:"read_header_timeout"`
	ReadTimeout        string   `yaml:"read_timeout"`
	WriteTimeout       string   `yaml:"write_timeout"`
	IdleTimeout        string   `yaml:"idle_timeout"`
	ShutdownGrace      string   `yaml:"shutdown_grace"`
	MaxRequestBytes    int64    `yaml:"max_request_bytes"`
	DevInsecureCookies bool     `yaml:"dev_insecure_cookies"`
	// AndroidAssetLinksJSON is /.well-known/assetlinks.json, from KY_ANDROID_ASSETLINKS_JSON only.
	AndroidAssetLinksJSON string `yaml:"-"`
}
type Secrets struct {
	PairingSecret string `yaml:"pairing_secret"`
	ServerSaltKey string `yaml:"server_salt_key"`
}
type Limits struct {
	AttachmentMaxBytes int64  `yaml:"attachment_max_bytes"`
	ChunkBytes         int64  `yaml:"chunk_bytes"`
	ObjectMaxBytes     int64  `yaml:"object_max_bytes"`
	UploadSessionTTL   string `yaml:"upload_session_ttl"`
	UserQuotaBytes     int64  `yaml:"user_quota_bytes"`
	TeamQuotaBytes     int64  `yaml:"team_quota_bytes"`
}
type GC struct {
	Enabled   bool   `yaml:"enabled"`
	Retention string `yaml:"retention"`
	Interval  string `yaml:"interval"`
}

// Audit.Retention is how long audit records are kept; empty or "0" keeps them for good.
type Audit struct {
	Retention string `yaml:"retention"`
}
type RateLimit struct {
	LoginPerMinute    int `yaml:"login_per_minute"`
	PairingPerHour    int `yaml:"pairing_per_hour"`
	UploadPerMinute   int `yaml:"upload_per_minute"`
	InvitationPerHour int `yaml:"invitation_per_hour"`
	LinkPollPerMinute int `yaml:"link_poll_per_minute"`
	// SSOStartPerMinute is the per-address (IPv6 /64) bucket for starting Single Sign-On: the
	// browser OIDC start, the sign-in route lookup and the Android start. Those only hand the user
	// to the identity provider, which checks credentials, so it is sized for a whole office behind
	// one NAT address, not for guessing. Steps that bind or register anything stay tight.
	SSOStartPerMinute int `yaml:"sso_start_per_minute" json:",omitempty"`
	// ExemptNetworks are office networks whose sign-in requests skip the per-IP buckets
	// (ky-primitives/netallow rules); the admin setting adds to them.
	ExemptNetworks []string `yaml:"exempt_networks"`
}
type Log struct {
	Level  string `yaml:"level"`
	Format string `yaml:"format"`
}

// Backup configures sealed-capsule backups. The schedule here is only the
// default; the admin setting in the UI overrides it.
type Backup struct {
	BlobTarget           BlobTarget `yaml:"blob_target"`
	Dir                  string     `yaml:"dir"`                    // KYNOTES_BACKUP_DIR: local directory for sealed copies
	Keep                 int        `yaml:"keep"`                   // KYNOTES_BACKUP_KEEP: newest N local copies kept
	DepositInterval      string     `yaml:"deposit_interval"`       // KYNOTES_BACKUP_DEPOSIT_INTERVAL: "0" disables, floor 15m
	AllowPrivateRecovery bool       `yaml:"allow_private_recovery"` // KYNOTES_BACKUP_ALLOW_PRIVATE_RECOVERY: admit a LAN KyRecovery
}

// AppName is the service name sealed into every capsule and pinned by
// KyRecovery at pairing.
const AppName = "KyNotes"

// MinBackupDepositInterval is the shortest schedule accepted: every run
// snapshots the whole database.
const MinBackupDepositInterval = 15 * time.Minute

func Defaults() Config {
	return Config{Server: Server{Bind: "0.0.0.0:8080", BehindProxy: true, TrustedProxies: []string{"127.0.0.1/32"}, ReadHeaderTimeout: "10s", ReadTimeout: "60s", WriteTimeout: "120s", IdleTimeout: "120s", ShutdownGrace: "20s", MaxRequestBytes: 1048576}, DataDir: "/data", Limits: Limits{AttachmentMaxBytes: 26214400, ChunkBytes: 4194304, ObjectMaxBytes: 10485760, UploadSessionTTL: "15m", UserQuotaBytes: 1073741824, TeamQuotaBytes: 5368709120}, GC: GC{Enabled: true, Retention: "168h", Interval: "1h"}, RateLimit: RateLimit{LoginPerMinute: 10, PairingPerHour: 20, UploadPerMinute: 60, InvitationPerHour: 30, LinkPollPerMinute: 60, SSOStartPerMinute: 300}, Log: Log{Level: "info", Format: "json"}, Backup: Backup{Keep: 7, DepositInterval: "24h"}}
}

func Load(path string) (Config, error) { return load(path, false) }

// LoadExisting is for commands that contact an initialized server. Missing keys
// are errors; inspection must never initialize data directories or credentials.
func LoadExisting(path string) (Config, error) { return loadMode(path, false, false) }

// LoadBlobTargetProbe permits an absent SFTP pin only for the rejecting discovery
// handshake. offsite.Test never authenticates to an unpinned host.
func LoadBlobTargetProbe(path string) (Config, error) { return load(path, true) }

func load(path string, probe bool) (Config, error) {
	return loadMode(path, probe, true)
}

// Bind reads only the listen address: no secrets, no validation, no writes.
func Bind(path string) (string, error) {
	c, err := parse(path)
	return c.Server.Bind, err
}

// DataDir reads only the data directory: no secrets, no validation, no writes.
func DataDir(path string) (string, error) {
	c, err := parse(path)
	return c.DataDir, err
}

func parse(path string) (Config, error) {
	c, err := parseFile(path)
	if err != nil {
		return c, err
	}
	return c, applyEnv(&c)
}

func parseFile(path string) (Config, error) {
	c := Defaults()
	if path != "" {
		b, err := os.ReadFile(path)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return c, err
		}
		if err == nil {
			if err = yaml.Unmarshal(b, &c); err != nil {
				return c, err
			}
		}
	}
	return c, nil
}

func loadMode(path string, probe, createSecrets bool) (Config, error) {
	c, err := parse(path)
	if err != nil {
		return c, err
	}
	if err := loadSecretsMode(&c, createSecrets); err != nil {
		return c, err
	}
	if probe {
		validation := c
		validation.Backup.BlobTarget = BlobTarget{}
		if err := Validate(validation); err != nil {
			return c, err
		}
		if target := c.Backup.BlobTarget; target.URL != "" {
			u, err := url.Parse(target.URL)
			if err != nil {
				return c, errors.New("invalid blob probe target")
			}
			if err := blobTransportPolicy(u, target); err != nil {
				return c, err
			}
			if _, err := offsite.Parse(target.Offsite()); err != nil {
				return c, errors.New("invalid blob probe target")
			}
		}
		return c, nil
	}
	return c, validate(c, createSecrets)
}
func loadSecrets(c *Config) error {
	return loadSecretsMode(c, true)
}

func loadSecretsMode(c *Config, create bool) error {
	if os.Getenv("KYNOTES_TENANCY") == "multi" {
		c.Secrets.PairingSecret = os.Getenv("KYNOTES_SECRETS_PAIRING_SECRET")
		c.Secrets.ServerSaltKey = os.Getenv("KYNOTES_SECRETS_SERVER_SALT_KEY")
		if len(c.Secrets.PairingSecret) < 32 || len(c.Secrets.ServerSaltKey) < 32 {
			return errors.New("multi mode requires pairing and server-salt keys in environment")
		}
		return nil
	}
	if c.DataDir == "" {
		return nil
	}
	if c.Secrets.PairingSecret != "" && c.Secrets.ServerSaltKey != "" {
		return nil
	}
	dir := filepath.Join(c.DataDir, "secrets")
	if create {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return err
		}
	}
	for name, dst := range map[string]*string{"pairing.key": &c.Secrets.PairingSecret, "serversalt.key": &c.Secrets.ServerSaltKey} {
		if *dst != "" {
			continue
		}
		// An existing file that does not decode to 32 bytes is an error, never
		// replaced and never silently an empty secret.
		load := keyfile.LoadEncoded
		if create {
			load = keyfile.LoadOrCreateEncoded
		}
		raw, err := load(filepath.Join(dir, name), 32, keyfile.Base64)
		if err != nil {
			return fmt.Errorf("secrets/%s: %w", name, err)
		}
		*dst = string(raw)
	}
	return nil
}
func applyEnv(c *Config) error {
	if err := tenancyEnv(); err != nil {
		return err
	}
	return applyEnvValues(c)
}

func applyEnvValues(c *Config) error {
	applyBlobEnv(&c.Backup.BlobTarget)
	links, err := loadAndroidAssetLinks(os.Getenv("KY_ANDROID_ASSETLINKS_JSON"), HostedBuild || os.Getenv("KYNOTES_TENANCY") == "multi")
	if err != nil {
		return err
	}
	c.Server.AndroidAssetLinksJSON = links
	if v := os.Getenv("KYNOTES_PORT"); v != "" {
		c.Server.Bind = "0.0.0.0:" + v
	} else if v := os.Getenv("PORT"); v != "" {
		c.Server.Bind = "0.0.0.0:" + v
	}
	if v := os.Getenv("KYNOTES_SERVER_BIND"); v != "" {
		c.Server.Bind = v
	}
	if v := os.Getenv("KYNOTES_DATA_DIR"); v != "" {
		c.DataDir = v
	}
	if v := os.Getenv("KYNOTES_SERVER_BEHIND_PROXY"); v != "" {
		c.Server.BehindProxy, _ = strconv.ParseBool(v)
	}
	if v := os.Getenv("TRUSTED_PROXY_CIDRS"); v != "" {
		c.Server.TrustedProxies = splitList(v)
		c.Server.BehindProxy = true
	}
	if v := os.Getenv("KYNOTES_SERVER_TRUSTED_PROXIES"); v != "" {
		c.Server.TrustedProxies = splitList(v)
	}
	if v := os.Getenv("KYNOTES_SERVER_DEV_INSECURE_COOKIES"); v != "" {
		c.Server.DevInsecureCookies, _ = strconv.ParseBool(v)
	}
	if v := os.Getenv("KYNOTES_SERVER_MAX_REQUEST_BYTES"); v != "" {
		if err := parseEnvInt64(v, &c.Server.MaxRequestBytes, "server.max_request_bytes"); err != nil {
			return err
		}
	}
	if v := os.Getenv("KYNOTES_SECRETS_PAIRING_SECRET"); v != "" {
		c.Secrets.PairingSecret = v
	}
	if v := os.Getenv("KYNOTES_SECRETS_SERVER_SALT_KEY"); v != "" {
		c.Secrets.ServerSaltKey = v
	}
	if v := os.Getenv("KYNOTES_LIMITS_ATTACHMENT_MAX_BYTES"); v != "" {
		if err := parseEnvInt64(v, &c.Limits.AttachmentMaxBytes, "limits.attachment_max_bytes"); err != nil {
			return err
		}
	}
	if v := os.Getenv("KYNOTES_LIMITS_CHUNK_BYTES"); v != "" {
		if err := parseEnvInt64(v, &c.Limits.ChunkBytes, "limits.chunk_bytes"); err != nil {
			return err
		}
	}
	if v := os.Getenv("KYNOTES_LIMITS_OBJECT_MAX_BYTES"); v != "" {
		if err := parseEnvInt64(v, &c.Limits.ObjectMaxBytes, "limits.object_max_bytes"); err != nil {
			return err
		}
	}
	if v := os.Getenv("KYNOTES_LIMITS_UPLOAD_SESSION_TTL"); v != "" {
		c.Limits.UploadSessionTTL = v
	}
	if v := os.Getenv("KYNOTES_LIMITS_USER_QUOTA_BYTES"); v != "" {
		if err := parseEnvInt64(v, &c.Limits.UserQuotaBytes, "limits.user_quota_bytes"); err != nil {
			return err
		}
	}
	if v := os.Getenv("KYNOTES_LIMITS_TEAM_QUOTA_BYTES"); v != "" {
		if err := parseEnvInt64(v, &c.Limits.TeamQuotaBytes, "limits.team_quota_bytes"); err != nil {
			return err
		}
	}
	if v := os.Getenv("KYNOTES_GC_ENABLED"); v != "" {
		c.GC.Enabled, _ = strconv.ParseBool(v)
	}
	if v := os.Getenv("KYNOTES_GC_RETENTION"); v != "" {
		c.GC.Retention = v
	}
	if v := os.Getenv("KYNOTES_GC_INTERVAL"); v != "" {
		c.GC.Interval = v
	}
	if v := os.Getenv("KYNOTES_AUDIT_RETENTION"); v != "" {
		c.Audit.Retention = v
	}
	if v := os.Getenv("KYNOTES_RATELIMIT_LOGIN_PER_MINUTE"); v != "" {
		if err := parseEnvLimit(v, &c.RateLimit.LoginPerMinute, "KYNOTES_RATELIMIT_LOGIN_PER_MINUTE"); err != nil {
			return err
		}
	}
	if v := os.Getenv("KYNOTES_RATELIMIT_PAIRING_PER_HOUR"); v != "" {
		if err := parseEnvLimit(v, &c.RateLimit.PairingPerHour, "KYNOTES_RATELIMIT_PAIRING_PER_HOUR"); err != nil {
			return err
		}
	}
	if v := os.Getenv("KYNOTES_RATELIMIT_UPLOAD_PER_MINUTE"); v != "" {
		if err := parseEnvLimit(v, &c.RateLimit.UploadPerMinute, "KYNOTES_RATELIMIT_UPLOAD_PER_MINUTE"); err != nil {
			return err
		}
	}
	if v := os.Getenv("KYNOTES_RATELIMIT_INVITATION_PER_HOUR"); v != "" {
		if err := parseEnvLimit(v, &c.RateLimit.InvitationPerHour, "KYNOTES_RATELIMIT_INVITATION_PER_HOUR"); err != nil {
			return err
		}
	}
	if v := os.Getenv("KYNOTES_RATELIMIT_LINK_POLL_PER_MINUTE"); v != "" {
		if err := parseEnvLimit(v, &c.RateLimit.LinkPollPerMinute, "KYNOTES_RATELIMIT_LINK_POLL_PER_MINUTE"); err != nil {
			return err
		}
	}
	if v := os.Getenv("KYNOTES_RATELIMIT_SSO_START_PER_MINUTE"); v != "" {
		if err := parseEnvLimit(v, &c.RateLimit.SSOStartPerMinute, "KYNOTES_RATELIMIT_SSO_START_PER_MINUTE"); err != nil {
			return err
		}
	}
	if v := os.Getenv("KYNOTES_RATELIMIT_EXEMPT_NETWORKS"); v != "" {
		c.RateLimit.ExemptNetworks = splitList(v)
	}
	if v := os.Getenv("KYNOTES_LOG_LEVEL"); v != "" {
		c.Log.Level = v
	}
	if v := os.Getenv("KYNOTES_LOG_FORMAT"); v != "" {
		c.Log.Format = v
	}
	if v := os.Getenv("KYNOTES_BACKUP_DIR"); v != "" {
		c.Backup.Dir = v
	}
	if v := os.Getenv("KYNOTES_BACKUP_KEEP"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return errors.New("KYNOTES_BACKUP_KEEP: want a positive integer")
		}
		c.Backup.Keep = n
	}
	if v := os.Getenv("KYNOTES_BACKUP_DEPOSIT_INTERVAL"); v != "" {
		c.Backup.DepositInterval = v
	}
	if v := os.Getenv("KYNOTES_BACKUP_ALLOW_PRIVATE_RECOVERY"); v != "" {
		c.Backup.AllowPrivateRecovery = v == "true" || v == "1"
	}
	return nil
}

// testIssuer refuses an issuer outside the reserved .test domain (RFC 2606), so a test build
// deployed by mistake cannot take tokens from a real issuer.
func testIssuer(issuer string) error {
	u, err := url.Parse(issuer)
	if err != nil || u.Scheme != "https" || u.User != nil || u.ForceQuery || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("KYNOTES_SSO_ISSUER: this end-to-end test build serves only an https issuer under .test, got %q", issuer)
	}
	host := strings.ToLower(u.Hostname())
	if len(host) <= len(".test") || !strings.HasSuffix(host, ".test") {
		return fmt.Errorf("KYNOTES_SSO_ISSUER: this end-to-end test build serves only an https issuer under .test, got %q", issuer)
	}
	return nil
}

// tenancyEnv refuses what this release cannot run, so an operator who asks for multi-tenant
// mode is never served single-tenant by mistake. Only the build-tagged constant (gate_release.go)
// opens multi-tenant startup for the suite end-to-end run; a bool, so -ldflags -X cannot.
func tenancyEnv() error {
	mode := os.Getenv("KYNOTES_TENANCY")
	// A hosted build has no single-tenant mode to fall back to (ky-kubernetes docs/HOSTED-BUILD.md).
	if HostedBuild && mode != "multi" {
		return errors.New("this is a hosted build: KYNOTES_TENANCY=multi is required")
	}
	switch mode {
	case "", "single":
	case "multi":
		if !multiTenantBuild {
			return errors.New("KYNOTES_TENANCY: multi is not available in this release")
		}
		if HostedBuild {
			return hostedIssuer(os.Getenv("KYNOTES_SSO_ISSUER"))
		}
		return testIssuer(os.Getenv("KYNOTES_SSO_ISSUER"))
	default:
		return errors.New("KYNOTES_TENANCY: must be single or multi")
	}
	for _, name := range []string{"KYNOTES_STAFF_ORG_ID", "KY_CELLS", "KYNOTES_REGION", "KYNOTES_DB_DSN", "KYNOTES_SSO_ISSUER", "KYNOTES_SSO_CLIENT_ID", "KYNOTES_SSO_CLIENT_SECRET", "KYNOTES_SSO_HMAC_SECRET"} {
		if os.Getenv(name) != "" {
			return fmt.Errorf("%s: set only in multi-tenant mode", name)
		}
	}
	return nil
}

// MaxCells is KyIdentity's cap on an app's region map (Cells, "Limits").
const MaxCells = 32

// Cells reads KY_CELLS, the cells (KyIdentity home regions) a multi-mode deployment serves:
// comma-separated slugs, each once, at most MaxCells (Cells, C1). KYNOTES_REGION, the earlier
// single region, is still read as a one-cell list; setting both is refused.
func Cells() ([]string, error) {
	raw, region := os.Getenv("KY_CELLS"), os.Getenv("KYNOTES_REGION")
	switch {
	case raw != "" && region != "":
		return nil, errors.New("KY_CELLS replaces KYNOTES_REGION: set only KY_CELLS")
	case raw == "" && region == "":
		return nil, errors.New("KY_CELLS is required: the cells this deployment serves, comma-separated (KYNOTES_REGION names one)")
	case raw == "":
		raw = region
	}
	var cells []string
	for _, c := range strings.Split(raw, ",") {
		if c = strings.TrimSpace(c); !blobstore.ValidCell(c) || slices.Contains(cells, c) {
			return nil, fmt.Errorf("KY_CELLS: %q is not a home region slug, or is listed twice", c)
		}
		cells = append(cells, c)
	}
	if len(cells) > MaxCells {
		return nil, fmt.Errorf("KY_CELLS: at most %d cells", MaxCells)
	}
	return cells, nil
}

// parseEnvLimit reads a rate limit. Limits cannot be turned off: anything but a positive integer is an error.
func parseEnvLimit(value string, dst *int, name string) error {
	n, err := strconv.Atoi(value)
	if err != nil || n < 1 {
		return fmt.Errorf("%s: want a positive integer", name)
	}
	*dst = n
	return nil
}
func parseEnvInt64(value string, dst *int64, name string) error {
	n, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		return fmt.Errorf("%s: invalid: %w", name, err)
	}
	*dst = n
	return nil
}
func duration(name, value string) error {
	d, err := time.ParseDuration(value)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	if d <= 0 {
		return fmt.Errorf("%s: must be positive", name)
	}
	return nil
}

// capsuleCommands work on the capsules of a single-tenant install.
var capsuleCommands = []string{"deposit", "export-capsule", "backup-drill", "restore"}

// MultiOnlyCommand refuses capsuleCommands in multi mode; in a release build also the maintenance
// commands that act only on a multi-tenant install (owner, 28 Nov), and in a hosted build everything
// single-tenant. pg-backup and pg-restore stay: docs/RESTORE.md uses them.
func MultiOnlyCommand(args []string) error {
	// A hosted build runs the server (flags only) and hostedCommands, all in multi mode.
	if HostedBuild {
		if len(args) > 0 && !strings.HasPrefix(args[0], "-") && !slices.Contains(hostedCommands, args[0]) {
			return fmt.Errorf("%s: not available in this hosted build", args[0])
		}
		return tenancyEnv()
	}
	if len(args) == 0 {
		return nil
	}
	if os.Getenv("KYNOTES_TENANCY") == "multi" && slices.Contains(capsuleCommands, args[0]) {
		return fmt.Errorf("%s: not available in multi mode, where the database is backed up instead", args[0])
	}
	if multiTenantBuild {
		return nil
	}
	switch {
	case args[0] == "accept-replica-config", args[0] == "qualify-object-store", args[0] == "blob-identity", args[0] == "check-files",
		args[0] == "user" && os.Getenv("KYNOTES_TENANCY") == "multi":
		return fmt.Errorf("%s: multi-tenant maintenance is not available in this release", args[0])
	}
	return nil
}

// ValidateTenancy checks the build and environment gate even for callers that construct Config directly.
func ValidateTenancy() error { return tenancyEnv() }

func Validate(c Config) error {
	return validate(c, true)
}

func validate(c Config, probeWrite bool) error {
	if err := ValidateBlobTarget(c.Backup.BlobTarget); err != nil {
		return err
	}
	if c.DataDir == "" {
		return errors.New("data_dir: required")
	}
	st, err := os.Stat(c.DataDir)
	if err != nil {
		return fmt.Errorf("data_dir: %w", err)
	}
	if !st.IsDir() {
		return errors.New("data_dir: not a directory")
	}
	if probeWrite {
		f, err := os.CreateTemp(c.DataDir, ".kynotes-write-")
		if err != nil {
			return fmt.Errorf("data_dir: not writable: %w", err)
		}
		name := f.Name()
		f.Close()
		os.Remove(name)
	}
	if _, _, err = net.SplitHostPort(c.Server.Bind); err != nil {
		return fmt.Errorf("server.bind: invalid: %w", err)
	}
	if c.Server.DevInsecureCookies {
		host, _, _ := net.SplitHostPort(c.Server.Bind)
		if host != "127.0.0.1" && host != "::1" && host != "localhost" {
			return errors.New("server.dev_insecure_cookies: non-loopback bind")
		}
	}
	if c.Server.BehindProxy && len(c.Server.TrustedProxies) == 0 {
		return errors.New("server.trusted_proxies: required when behind_proxy")
	}
	for _, p := range c.Server.TrustedProxies {
		if _, err := ParseTrustedProxy(p); err != nil {
			return fmt.Errorf("server.trusted_proxies: %q is not an IP address or CIDR", p)
		}
	}
	if c.Limits.ChunkBytes < 65536 || c.Limits.ChunkBytes > c.Limits.AttachmentMaxBytes {
		return errors.New("limits.chunk_bytes: outside allowed range")
	}
	if c.Limits.AttachmentMaxBytes < 0 || c.Limits.ObjectMaxBytes < 0 || c.Limits.UserQuotaBytes < 0 || c.Limits.TeamQuotaBytes < 0 || c.Server.MaxRequestBytes < 0 {
		return errors.New("limits: byte sizes must not be negative")
	}
	if r := c.RateLimit; r.LoginPerMinute < 1 || r.PairingPerHour < 1 || r.UploadPerMinute < 1 || r.InvitationPerHour < 1 || r.LinkPollPerMinute < 1 || r.SSOStartPerMinute < 1 {
		return errors.New("ratelimit: every limit must be a positive integer")
	}
	if _, err := netallow.Parse(strings.Join(c.RateLimit.ExemptNetworks, ",")); err != nil {
		return fmt.Errorf("ratelimit.exempt_networks: %w", err)
	}
	if c.Limits.AttachmentMaxBytes < c.Limits.ChunkBytes {
		return errors.New("limits.attachment_max_bytes: smaller than chunk_bytes")
	}
	if c.GC.Enabled {
		d, e := time.ParseDuration(c.GC.Retention)
		if e != nil {
			return fmt.Errorf("gc.retention: %w", e)
		}
		if d < time.Hour {
			return errors.New("gc.retention: must be at least 1h")
		}
	}
	if c.Audit.Retention != "" {
		if d, err := time.ParseDuration(c.Audit.Retention); err != nil || d < 0 || (d != 0 && d < time.Hour) {
			return errors.New("audit.retention: 0 (keep for good), or at least 1h")
		}
	}
	if c.Secrets.PairingSecret != "" && len(c.Secrets.PairingSecret) < 32 {
		return errors.New("secrets.pairing_secret: too short")
	}
	// Synthetic login salts are an HMAC under this key; the library refuses
	// anything under 32 bytes, so refuse it here rather than serve empty salts.
	if c.Secrets.ServerSaltKey != "" && len(c.Secrets.ServerSaltKey) < 32 {
		return errors.New("secrets.server_salt_key: too short")
	}
	if c.Backup.Keep < 1 {
		return errors.New("backup.keep: must be at least 1")
	}
	if d, err := time.ParseDuration(c.Backup.DepositInterval); err != nil || d < 0 || d > 366*24*time.Hour || (d != 0 && d < MinBackupDepositInterval) {
		return fmt.Errorf("backup.deposit_interval: 0 (off), or %s through 8784h", MinBackupDepositInterval)
	}
	for _, p := range [][2]string{{"server.read_header_timeout", c.Server.ReadHeaderTimeout}, {"server.read_timeout", c.Server.ReadTimeout}, {"server.write_timeout", c.Server.WriteTimeout}, {"server.idle_timeout", c.Server.IdleTimeout}, {"server.shutdown_grace", c.Server.ShutdownGrace}, {"limits.upload_session_ttl", c.Limits.UploadSessionTTL}, {"gc.interval", c.GC.Interval}} {
		if err := duration(p[0], p[1]); err != nil {
			return err
		}
	}
	if abs, _ := filepath.Abs(c.DataDir); strings.HasPrefix(abs, "/tmp/") && !c.Server.DevInsecureCookies {
		return errors.New("data_dir: must not be inside /tmp")
	}
	return nil
}

// ParseTrustedProxy reads one trusted proxy entry: a CIDR, or a bare IP as its single-address network.
func ParseTrustedProxy(entry string) (*net.IPNet, error) {
	entry = strings.TrimSpace(entry)
	if strings.Contains(entry, "/") {
		_, network, err := net.ParseCIDR(entry)
		return network, err
	}
	ip := net.ParseIP(entry)
	if ip == nil {
		return nil, fmt.Errorf("invalid proxy address %q", entry)
	}
	if v4 := ip.To4(); v4 != nil {
		return &net.IPNet{IP: v4, Mask: net.CIDRMask(32, 32)}, nil
	}
	return &net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)}, nil
}

// splitList splits a comma-separated env value, trimming entries and dropping empty ones.
func splitList(v string) []string {
	var out []string
	for _, item := range strings.Split(v, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}
