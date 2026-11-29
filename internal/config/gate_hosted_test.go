//go:build kyhosted

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// hostedSetup writes a config file and sets a complete multi-tenant environment.
func hostedSetup(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte("data_dir: "+dir+"\nserver:\n  bind: 127.0.0.1:8080\n  dev_insecure_cookies: true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{
		"KYNOTES_TENANCY":                 "multi",
		"KYNOTES_STAFF_ORG_ID":            "org-staff",
		"KY_CELLS":                        "us-east-2",
		"KYNOTES_DB_DSN":                  "postgres://notes:pw@db/notes",
		"KYNOTES_SSO_ISSUER":              "https://id.zentri.me",
		"KYNOTES_SSO_CLIENT_ID":           "kynotes",
		"KYNOTES_SSO_CLIENT_SECRET":       "secret",
		"KYNOTES_SSO_HMAC_SECRET":         strings.Repeat("h", 32),
		"KYNOTES_SECRETS_PAIRING_SECRET":  strings.Repeat("p", 32),
		"KYNOTES_SECRETS_SERVER_SALT_KEY": strings.Repeat("s", 32),
	} {
		t.Setenv(k, v)
	}
	return path
}

// The hosted build serves exactly the compiled-in issuer hosts, nothing near them.
func TestHostedBuildIssuer(t *testing.T) {
	for issuer, ok := range map[string]bool{
		"https://id.zentri.me":             true,
		"https://id.zentri.me/":            true,
		"https://ID.Zentri.ME":             true,
		"https://id.staging.zentri.me":     true,
		"":                                 false,
		"https://id.e2e.test":              false,
		"https://zentri.me":                false,
		"https://evil.id.zentri.me":        false,
		"https://id.zentri.me.example.com": false,
		"https://id.zentri.me:8443":        false,
		"https://id.zentri.me:443":         false,
		"http://id.zentri.me":              false,
		"https://user@id.zentri.me":        false,
		"https://id.zentri.me/realm":       false,
		"https://id.zentri.me?x=1":         false,
		"https://id.zentri.me#x":           false,
		"://bad":                           false,
	} {
		t.Run(issuer, func(t *testing.T) {
			path := hostedSetup(t)
			t.Setenv("KYNOTES_SSO_ISSUER", issuer)
			for name, check := range map[string]func() error{
				"Load":    func() error { _, err := Load(path); return err },
				"Bind":    func() error { _, err := Bind(path); return err },
				"DataDir": func() error { _, err := DataDir(path); return err },
			} {
				err := check()
				if ok && err != nil {
					t.Errorf("%s: %v", name, err)
				}
				if !ok && (err == nil || !strings.Contains(err.Error(), "this is a hosted build: the issuer must be https://id.zentri.me or https://id.staging.zentri.me")) {
					t.Errorf("%s: got %v, want the hosted issuer refusal", name, err)
				}
			}
		})
	}
}

// The hosted build has no single-tenant mode: unset, empty, single or anything else stops it,
// for the server and for every command.
func TestHostedBuildMode(t *testing.T) {
	const want = "this is a hosted build: KYNOTES_TENANCY=multi is required"
	for _, mode := range []string{"unset", "", "single", "Multi", "multi "} {
		t.Run(mode, func(t *testing.T) {
			path := hostedSetup(t)
			t.Setenv("KYNOTES_TENANCY", mode)
			if mode == "unset" {
				os.Unsetenv("KYNOTES_TENANCY")
			}
			if _, err := Load(path); err == nil || err.Error() != want {
				t.Errorf("Load: got %v, want %q", err, want)
			}
			for _, args := range [][]string{nil, {"-config", path}, {"user", "add"}, {"healthcheck"}} {
				if err := MultiOnlyCommand(args); err == nil || err.Error() != want {
					t.Errorf("%v: got %v, want %q", args, err, want)
				}
			}
		})
	}
}

// In multi mode the hosted build runs the server and hostedCommands; every command that acts
// on a single-tenant install is refused.
func TestHostedBuildCommands(t *testing.T) {
	hostedSetup(t)
	for _, args := range [][]string{nil, {"-config", "x"}, {"--check-config"}, {"healthcheck"}, {"accept-replica-config"},
		{"qualify-object-store"}, {"blob-identity", "status"}, {"user", "add"}, {"pg-backup"}, {"pg-restore"}, {"prepare-postgres-restore"}} {
		if err := MultiOnlyCommand(args); err != nil {
			t.Errorf("%v: %v", args, err)
		}
	}
	for _, cmd := range []string{"apply-setup", "bootstrap-admin", "gc", "copy-data-dir", "restore-data-dir", "restore",
		"deposit", "mirror-blobs", "quota", "integrity-check", "unknown"} {
		if err := MultiOnlyCommand([]string{cmd}); err == nil || err.Error() != cmd+": not available in this hosted build" {
			t.Errorf("%s: got %v, want the hosted refusal", cmd, err)
		}
	}
}
