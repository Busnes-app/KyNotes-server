package blobstore

import (
	"encoding/hex"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/Busnes-app/kynotes-server/internal/ids"
)

// cellSlug is KyIdentity's home region slug (Cells, C1).
var cellSlug = regexp.MustCompile(`^[a-z][a-z0-9-]{1,31}$`)

// DefaultAppPrefix is KyNotes' first object-key segment (KYNOTES_BLOB_S3_PREFIX).
const DefaultAppPrefix = "kynotes"

// appPrefix is one key segment, so no app's prefix can sit inside another app's keys.
var appPrefix = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)

// ValidAppPrefix reports whether app is a per-app key prefix: one nonempty segment, no
// slash and no "..". Apps sharing a bucket keep every key, list and purge under "<app>/".
func ValidAppPrefix(app string) bool {
	return appPrefix.MatchString(app) && !strings.Contains(app, "..")
}

// ValidCell reports whether cell is a home region slug, safe as an object-key component.
func ValidCell(cell string) bool { return cellSlug.MatchString(cell) }

// OrgPrefix, BlobKey and UploadPartKey narrow object-key components at the storage boundary.
// They do not select a backend or introduce a shared-volume implementation. An org's keys sit
// under its app prefix and its cell (its home_region, fixed: orgs never move), so apps and
// cells can share a bucket; so do the control objects (ControlPrefix) and archives.
func OrgPrefix(app, cell, org string) (string, error) {
	if !ValidAppPrefix(app) || !ValidCell(cell) || len(org) == 0 || len(org) > 128 {
		return "", os.ErrInvalid
	}
	for _, c := range org {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return "", os.ErrInvalid
		}
	}
	return app + "/cells/" + cell + "/orgs/" + org + "/", nil
}

// ControlPrefix holds the shared-store identity objects (store-id, probes/) of the install
// whose recorded cell is cell (owner D13), so deployments of other cells can share a bucket.
func ControlPrefix(app, cell string) (string, error) {
	if !ValidAppPrefix(app) || !ValidCell(cell) {
		return "", os.ErrInvalid
	}
	return app + "/cells/" + cell + "/control/", nil
}
func BlobKey(app, cell, org, digest string) (string, error) {
	prefix, err := OrgPrefix(app, cell, org)
	if err != nil {
		return "", err
	}
	if len(digest) != 64 || digest != strings.ToLower(digest) {
		return "", os.ErrInvalid
	}
	if _, err := hex.DecodeString(digest); err != nil {
		return "", os.ErrInvalid
	}
	return prefix + "blobs/" + digest[:2] + "/" + digest[2:4] + "/" + digest, nil
}
func UploadPartKey(app, cell, org, id string, index int64) (string, error) {
	prefix, err := OrgPrefix(app, cell, org)
	if err != nil {
		return "", err
	}
	if ids.Validate("ups", id) != nil || index < 0 {
		return "", os.ErrInvalid
	}
	return prefix + "uploads/" + id + "/" + strconv.FormatInt(index, 10), nil
}
