package blobstore_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	shareds3 "github.com/Busnes-app/ky-primitives/s3"
	"github.com/Busnes-app/kynotes-server/internal/blobstore"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

// expectFile stores body for org and makes its notebook page's version n refer to it.
func expectFile(t *testing.T, db *sql.DB, client *shareds3.Client, org string, version int, body string) string {
	t.Helper()
	digest := putBlob(t, db, client, org, []byte(body), time.Now())
	if _, err := db.Exec(`INSERT INTO object_versions(object_id,version,blob_digest,ciphertext_bytes,key_generation,change_seq,created_at,org_id) VALUES(?,?,?,1,1,1,'t',?)`, "obj_"+strings.TrimPrefix(org, "org_"), version, digest, org); err != nil {
		t.Fatal(err)
	}
	return digest
}

func checkObjects(t *testing.T, db *sql.DB, client *shareds3.Client) (int, []storage.ObjectProblem, error) {
	t.Helper()
	var got []storage.ObjectProblem
	n, err := storage.CheckObjects(t.Context(), db, stores(t, db, client), func(p storage.ObjectProblem) error { got = append(got, p); return nil })
	return n, got, err
}

// Every row of every org is looked up under its own org, whatever the org's state, and nothing is
// written in either place.
func testCheckObjects(t *testing.T, db *sql.DB, client *shareds3.Client) {
	kept := expectFile(t, db, client, "org_a", 1, "same bytes in both")
	lost := expectFile(t, db, client, "org_b", 1, "same bytes in both")
	cut := expectFile(t, db, client, "org_b", 2, "stored whole")
	unused := putBlob(t, db, client, "org_a", []byte("nothing refers to it"), time.Now())
	if n, got, err := checkObjects(t, db, client); err != nil || n != 4 || got != nil {
		t.Fatalf("complete store: %d %v %v", n, got, err)
	}
	if kept != lost {
		t.Fatal("the fixture needs one digest in two orgs")
	}
	key := func(org, digest string) string {
		k, err := blobstore.BlobKey("kynotes", cellOf(org), org, digest)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	// A plain DELETE: on a versioned bucket the earlier version stays, and the file is missing all the same.
	for _, k := range []string{key("org_b", lost), key("org_a", unused)} {
		if _, err := client.Delete(t.Context(), k, ""); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := client.Put(t.Context(), key("org_b", cut), strings.NewReader("cut"), 3); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE orgs SET status='suspended' WHERE id='org_b'`); err != nil {
		t.Fatal(err)
	}
	before := tableText(t, db)
	want := []storage.ObjectProblem{{Org: "org_a", Digest: unused, Missing: true, Unused: true}, {Org: "org_b", Digest: lost, Missing: true}, {Org: "org_b", Digest: cut, Size: 3}}
	if lost > cut {
		want[1], want[2] = want[2], want[1]
	}
	n, got, err := checkObjects(t, db, client)
	if err != nil || n != 4 || !reflect.DeepEqual(got, want) {
		t.Fatalf("checked %d: %v\n got %+v\nwant %+v", n, err, got, want)
	}
	if after := tableText(t, db); after != before {
		t.Fatalf("the check changed the database:\n%s\n%s", before, after)
	}
}

func tableText(t *testing.T, db *sql.DB) (s string) {
	t.Helper()
	if err := db.QueryRow(`SELECT (SELECT string_agg(b::text,'|' ORDER BY b::text) FROM blobs b)||(SELECT string_agg(o::text,'|' ORDER BY o::text) FROM orgs o)||(SELECT string_agg(s::text,'|' ORDER BY s::text) FROM server_settings s)`).Scan(&s); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestCheckObjectsReportsWhatTheStoreLacks(t *testing.T) {
	db := runtimeDatabase(t)
	f, client := newObjectFixture(t)
	testCheckObjects(t, db, client)
	f.mu.Lock()
	defer f.mu.Unlock()
	puts := 0
	for _, n := range f.puts {
		puts += n
	}
	if puts != 5 { // the fixture's own: four files and the cut one
		t.Fatalf("the check wrote to the store: %d PUTs", puts)
	}
}

// The same on the disposable versioned server (CI object-store).
func TestCheckObjectsOnVersionedS3(t *testing.T) {
	if os.Getenv("KY_TEST_S3_ENDPOINT") == "" {
		t.Skip("set KY_TEST_S3_* for the disposable versioned S3 server")
	}
	db := runtimeDatabase(t)
	cfg, _ := blobstore.VersionedS3(t)
	client, err := shareds3.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	erase := func() {
		for _, org := range []string{"org_a", "org_b"} {
			prefix, err := blobstore.OrgPrefix("kynotes", cellOf(org), org)
			if err == nil {
				err = client.DeletePrefix(context.Background(), prefix)
			}
			if err != nil {
				t.Error(err)
			}
		}
	}
	erase()
	defer erase()
	testCheckObjects(t, db, client)
	wrong := cfg
	wrong.SecretKey = "not-the-secret"
	refused, err := shareds3.New(wrong)
	if err != nil {
		t.Fatal(err)
	}
	if _, got, err := checkObjects(t, db, refused); err == nil || got != nil {
		t.Fatalf("a refused lookup was taken for an answer: %v %v", got, err)
	}
}

// More rows than one page: each is checked once, and the missing ones on both sides of the page
// break and at the end are found. An error of the store is never a missing file.
func TestCheckObjectsPages(t *testing.T) {
	db := runtimeDatabase(t)
	f, client := newObjectFixture(t)
	const total = 2100
	var values []string
	digest := func(i int) string { return fmt.Sprintf("%064x", i) }
	f.mu.Lock()
	for i := range total {
		values = append(values, fmt.Sprintf(`('org_a','%s',1,'t')`, digest(i)))
		if i != 999 && i != 1000 && i != total-1 {
			key, err := blobstore.BlobKey("kynotes", "eu", "org_a", digest(i))
			if err != nil {
				t.Error(err)
			}
			f.objects[key] = []byte("x")
		}
	}
	f.mu.Unlock()
	if _, err := db.Exec(`INSERT INTO blobs(org_id,digest,size_bytes,created_at) VALUES ` + strings.Join(values, ",")); err != nil {
		t.Fatal(err)
	}
	n, got, err := checkObjects(t, db, client)
	if err != nil || n != total || len(got) != 3 || got[0].Digest != digest(999) || got[1].Digest != digest(1000) || got[2].Digest != digest(total-1) {
		t.Fatalf("checked %d: %+v %v", n, got, err)
	}
	stop := errors.New("full disk")
	if _, err := storage.CheckObjects(t.Context(), db, stores(t, db, client), func(storage.ObjectProblem) error { return stop }); !errors.Is(err, stop) {
		t.Fatal("a report that failed was ignored", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := storage.CheckObjects(ctx, db, stores(t, db, client), func(storage.ObjectProblem) error { return nil }); err == nil {
		t.Fatal("an interrupted check reported success")
	}
}
