// Package storagetest seeds fresh SQLite test databases from a single migrated
// image built once per test binary. Import only from *_test.go files so release
// binaries never link template-seeding code or the testing package.
package storagetest

import (
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/Busnes-app/kynotes-server/internal/storage"
)

var enableOnce sync.Once

// Enable installs a SQLite template seeder for fresh test databases in this
// test binary. Existing files (upgrade, restore, or encoding fixtures) bypass
// seeding and migrate normally. When KYNOTES_TEST_DATABASE_URL is set, tests
// target PostgreSQL and SQLite seeding is skipped.
func Enable() {
	enableOnce.Do(func() {
		if os.Getenv("KYNOTES_TEST_DATABASE_URL") != "" {
			return
		}
		dir, err := os.MkdirTemp("", "kynotes-sqlite-tmpl-*")
		if err != nil {
			return
		}
		defer os.RemoveAll(dir)
		p := filepath.Join(dir, "tmpl.sqlite")
		s, err := storage.Open(p)
		if err != nil {
			return
		}
		_, _ = s.DB().Exec(`PRAGMA wal_checkpoint(TRUNCATE); PRAGMA journal_mode=DELETE;`)
		if err := s.Close(); err != nil {
			return
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return
		}
		storage.SetTestSQLiteSeeder(func(path string) {
			if path == "" || strings.HasPrefix(path, ":memory:") || strings.Contains(path, "?") {
				return
			}
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				return
			}
			tmp, err := os.CreateTemp(filepath.Dir(path), ".kynotes-tmpl-*")
			if err != nil {
				return
			}
			tmpName := tmp.Name()
			defer os.Remove(tmpName)
			if _, err := tmp.Write(data); err != nil {
				tmp.Close()
				return
			}
			if err := tmp.Close(); err != nil {
				return
			}
			// Link atomically creates path only if absent; if a concurrent Open beat us, keep theirs.
			_ = os.Link(tmpName, path)
		})
	})
}
