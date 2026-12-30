package app

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Busnes-app/kynotes-server/internal/blobstore"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

// check-files fails exactly when a file that something uses is missing, and names only IDs.
func TestCheckFilesFailsOnAMissingFile(t *testing.T) {
	if !storage.OnPostgresTest() {
		t.Skip("set KYNOTES_TEST_DATABASE_URL")
	}
	st, err := storage.Open(filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	digest := strings.Repeat("ab", 32)
	for _, q := range []string{
		`UPDATE server_settings SET value='multi' WHERE key='tenancy_mode'`,
		`INSERT INTO orgs(id,status,home_region) VALUES('org_a','active','us-east-2')`,
		`INSERT INTO blobs(org_id,digest,size_bytes,created_at) VALUES('org_a','` + digest + `',1,'t')`,
	} {
		if _, err := st.DB().Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	client := fakeObjects(t)
	stores := storage.CellObjectStores(st.DB(), func(cell, org string) (*blobstore.Objects, error) {
		return blobstore.NewObjects(client, blobstore.DefaultAppPrefix, cell, org, "", 1<<62)
	})
	run := func() (string, error) {
		var out bytes.Buffer
		err := checkFiles(t.Context(), st, stores, &out)
		return out.String(), err
	}
	if out, err := run(); err != nil || !strings.HasPrefix(out, "unused org_a "+digest+"\nchecked 1 files: 0 missing") {
		t.Fatalf("a file nothing uses: %q %v", out, err)
	}
	for _, q := range []string{
		`INSERT INTO users(id,username,auth_secret_hash,login_salt,login_iterations,created_at,updated_at,org_id) VALUES('usr_a','a','x','x',1,'t','t','org_a')`,
		`INSERT INTO containers(id,kind,owner_user_id,created_at,updated_at,org_id) VALUES('cnt_a','workbook','usr_a','t','t','org_a')`,
		`INSERT INTO attachments(id,container_id,blob_digest,preview_digest,ciphertext_bytes,metadata_ciphertext,key_generation,change_seq,created_at,org_id) VALUES('att_a','cnt_a','` + digest + `','',1,'x',1,1,'t','org_a')`,
	} {
		if _, err := st.DB().Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := run(); err == nil || !strings.HasPrefix(out, "missing org_a "+digest+"\nchecked 1 files: 1 missing") {
		t.Fatalf("a missing file: %q %v", out, err)
	}
	key, err := blobstore.BlobKey(blobstore.DefaultAppPrefix, "us-east-2", "org_a", digest)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Put(t.Context(), key, strings.NewReader("x"), 1); err != nil {
		t.Fatal(err)
	}
	if out, err := run(); err != nil || !strings.HasPrefix(out, "checked 1 files: 0 missing, 0 with another size") {
		t.Fatalf("a complete store: %q %v", out, err)
	}
}
