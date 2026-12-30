package config

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
)

// hostedIssuerHosts are the only issuers a hosted build serves (ky-kubernetes
// docs/HOSTED-BUILD.md): production and the qualification cell. Exact hosts, no suffixes.
var hostedIssuerHosts = []string{"id.krotri.app", "id.staging.krotri.app"}

// hostedIssuer refuses anything but exactly https://<a hosted issuer host>.
func hostedIssuer(issuer string) error {
	u, err := url.Parse(issuer)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Host != u.Hostname() || (u.Path != "" && u.Path != "/") ||
		u.RawQuery != "" || u.Fragment != "" || u.ForceQuery || u.Opaque != "" ||
		!slices.Contains(hostedIssuerHosts, strings.ToLower(u.Hostname())) {
		return fmt.Errorf("KYNOTES_SSO_ISSUER: this is a hosted build: the issuer must be https://%s, got %q",
			strings.Join(hostedIssuerHosts, " or https://"), issuer)
	}
	return nil
}

// hostedCommands are what a hosted build runs besides the server: the multi-tenant maintenance
// commands and the healthcheck. The others act on a single-tenant install.
var hostedCommands = []string{"healthcheck", "accept-replica-config", "qualify-object-store", "blob-identity", "check-files", "user",
	"pg-backup", "pg-restore", "prepare-postgres-restore"}
