package blobstore_test

import (
	"bytes"
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	shareds3 "github.com/Busnes-app/ky-primitives/s3"
	"github.com/Busnes-app/kynotes-server/internal/blobstore"
	"github.com/Busnes-app/kynotes-server/internal/ids"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

// versionedFixture is a versioned bucket under the hosted app policy: a plain DELETE writes a
// delete marker, and any DELETE with a versionId (s3:DeleteObjectVersion) is refused and
// counted. Every test using it fails if a version delete was attempted.
type versionedFixture struct {
	mu             sync.Mutex
	versions       map[string][]fixtureVersion // oldest first
	next           int
	versionDeletes []string
}

type fixtureVersion struct {
	id     string
	body   []byte
	marker bool
	at     time.Time
}

func newVersionedFixture(t *testing.T) (*versionedFixture, *shareds3.Client) {
	t.Helper()
	f := &versionedFixture{versions: map[string][]fixtureVersion{}}
	server := httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(server.Close)
	client, err := shareds3.New(shareds3.Config{Endpoint: server.URL, Bucket: "bucket", Region: "eu", AccessKey: "versioned-fixture-access", SecretKey: "versioned-fixture-secret", HTTP: server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if d := f.deniedDeletes(); len(d) != 0 {
			t.Errorf("version deletes attempted under the hosted policy: %v", d)
		}
	})
	return f, client
}

func (f *versionedFixture) deniedDeletes() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.versionDeletes...)
}

// current returns the readable version of key, if its latest entry holds data.
func (f *versionedFixture) current(key string) (fixtureVersion, bool) {
	vs := f.versions[key]
	if len(vs) == 0 || vs[len(vs)-1].marker {
		return fixtureVersion{}, false
	}
	return vs[len(vs)-1], true
}

// counts reports, for keys under prefix, how many hold data now and how many data versions exist.
func (f *versionedFixture) counts(prefix string) (current, data int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for key, vs := range f.versions {
		if !strings.HasPrefix(key, prefix) {
			continue
		}
		if _, ok := f.current(key); ok {
			current++
		}
		for _, v := range vs {
			if !v.marker {
				data++
			}
		}
	}
	return current, data
}

func (f *versionedFixture) serve(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") == "" {
		w.WriteHeader(403)
		return
	}
	key := strings.TrimPrefix(r.URL.Path, "/bucket/")
	f.mu.Lock()
	defer f.mu.Unlock()
	f.next++
	id := "v" + strconv.Itoa(f.next)
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/bucket":
		f.list(w, r)
	case r.Method == http.MethodPut:
		body, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(500)
			return
		}
		f.versions[key] = append(f.versions[key], fixtureVersion{id: id, body: body, at: time.Now()})
		w.Header().Set("X-Amz-Version-Id", id)
		w.WriteHeader(200)
	case r.Method == http.MethodDelete && r.URL.Query().Has("versionId"):
		f.versionDeletes = append(f.versionDeletes, key)
		w.WriteHeader(403) // the hosted policy: Deny s3:DeleteObjectVersion
	case r.Method == http.MethodDelete:
		f.versions[key] = append(f.versions[key], fixtureVersion{id: id, marker: true, at: time.Now()})
		w.Header().Set("X-Amz-Version-Id", id)
		w.Header().Set("X-Amz-Delete-Marker", "true")
		w.WriteHeader(204)
	default: // GET, HEAD
		v, ok := f.current(key)
		if !ok {
			w.WriteHeader(404)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(v.body)))
		w.Header().Set("Last-Modified", v.at.UTC().Format(http.TimeFormat))
		w.Header().Set("X-Amz-Version-Id", v.id)
		if r.Method == http.MethodGet {
			_, _ = w.Write(v.body)
		}
	}
}

// list answers ListObjectsV2 with current data objects and ListObjectVersions with every entry,
// each in one page.
func (f *versionedFixture) list(w http.ResponseWriter, r *http.Request) {
	prefix := r.URL.Query().Get("prefix")
	var keys []string
	for k := range f.versions {
		if strings.HasPrefix(k, prefix) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	type entry struct {
		XMLName   xml.Name
		Key       string
		VersionID string `xml:"VersionId,omitempty"`
		Size      *int64 `xml:"Size,omitempty"`
		Latest    bool   `xml:"IsLatest,omitempty"`
		Modified  string `xml:"LastModified"`
	}
	var entries []entry
	for _, k := range keys {
		if !r.URL.Query().Has("versions") {
			if v, ok := f.current(k); ok {
				size := int64(len(v.body))
				entries = append(entries, entry{XMLName: xml.Name{Local: "Contents"}, Key: k, Size: &size, Modified: v.at.UTC().Format(time.RFC3339)})
			}
			continue
		}
		vs := f.versions[k]
		for i := len(vs) - 1; i >= 0; i-- {
			e := entry{XMLName: xml.Name{Local: "Version"}, Key: k, VersionID: vs[i].id, Latest: i == len(vs)-1, Modified: vs[i].at.UTC().Format(time.RFC3339)}
			if vs[i].marker {
				e.XMLName.Local = "DeleteMarker"
			} else {
				size := int64(len(vs[i].body))
				e.Size = &size
			}
			entries = append(entries, e)
		}
	}
	root := "ListBucketResult"
	if r.URL.Query().Has("versions") {
		root = "ListVersionsResult"
	}
	_ = xml.NewEncoder(w).Encode(struct {
		XMLName   xml.Name
		Truncated bool `xml:"IsTruncated"`
		Entries   []entry
	}{XMLName: xml.Name{Local: root}, Entries: entries})
}

func markerStore(t *testing.T, client *shareds3.Client, org string) *blobstore.Objects {
	t.Helper()
	store, err := blobstore.NewObjects(client, "kynotes", cellOf(org), org, t.TempDir(), 64, blobstore.MarkerErasure())
	if err != nil {
		t.Fatal(err)
	}
	return store
}

// Delete, part cleanup and Purge hide objects with delete markers and keep every data version
// for the bucket lifecycle; reruns succeed and a hidden digest can be stored again.
func TestMarkerErasureHidesWithoutDeletingAVersion(t *testing.T) {
	fixture, client := newVersionedFixture(t)
	ctx := t.Context()
	store := markerStore(t, client, "org_a")
	body := []byte("hosted ciphertext")
	d := objectDigest(body)
	if err := store.Put(ctx, d, bytes.NewReader(body), int64(len(body))); err != nil {
		t.Fatal(err)
	}
	key, _ := blobstore.BlobKey("kynotes", "eu", "org_a", d)
	for range 2 { // a rerun is success
		if err := store.Delete(ctx, d); err != nil {
			t.Fatal(err)
		}
	}
	if current, data := fixture.counts(key); current != 0 || data != 1 {
		t.Fatalf("after Delete: current=%d data versions=%d, want 0 and 1", current, data)
	}
	if _, ok, err := store.Stat(ctx, d); ok || err != nil {
		t.Fatalf("a hidden blob is still readable: %v %v", ok, err)
	}
	if err := store.Put(ctx, d, bytes.NewReader(body), int64(len(body))); err != nil {
		t.Fatal("re-storing a hidden digest:", err)
	}
	if _, ok, _ := store.Stat(ctx, d); !ok {
		t.Fatal("the re-stored blob is not readable")
	}

	upload, err := ids.Mint("ups")
	if err != nil {
		t.Fatal(err)
	}
	for i := range int64(3) {
		if err := store.PutPart(ctx, upload, i, strings.NewReader("chunk"), 5); err != nil {
			t.Fatal(err)
		}
	}
	parts, _ := blobstore.UploadPartKey("kynotes", "eu", "org_a", upload, 0)
	parts = strings.TrimSuffix(parts, "0")
	if err := store.DeletePartsFrom(ctx, upload, 1); err != nil {
		t.Fatal(err)
	}
	if current, data := fixture.counts(parts); current != 1 || data != 3 {
		t.Fatalf("after DeletePartsFrom: current=%d data=%d, want 1 and 3", current, data)
	}
	if err := store.PutPart(ctx, upload, 1, strings.NewReader("other"), 5); err != nil {
		t.Fatal("rewriting a trimmed part:", err)
	}
	for range 2 {
		if err := store.DeleteParts(ctx, upload); err != nil {
			t.Fatal(err)
		}
	}
	if current, data := fixture.counts(parts); current != 0 || data != 4 {
		t.Fatalf("after DeleteParts: current=%d data=%d, want 0 and 4", current, data)
	}

	other := markerStore(t, client, "org_b")
	if err := other.Put(ctx, d, bytes.NewReader(body), int64(len(body))); err != nil {
		t.Fatal(err)
	}
	if err := store.PutPart(ctx, upload, 0, strings.NewReader("chunk"), 5); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := store.Purge(ctx, nil); err != nil {
			t.Fatal(err)
		}
	}
	prefix, _ := blobstore.OrgPrefix("kynotes", "eu", "org_a")
	if current, _ := fixture.counts(prefix); current != 0 {
		t.Fatalf("%d objects readable after Purge", current)
	}
	if digests, err := store.ListDigests(ctx); err != nil || len(digests) != 0 {
		t.Fatalf("ListDigests after Purge: %v %v", digests, err)
	}
	if _, ok, _ := other.Stat(ctx, d); !ok {
		t.Fatal("the purge hid another org's blob")
	}
}

// The fixture enforces the hosted policy: without MarkerErasure every erasure is refused, so the
// test above fails if a hosted path deletes a version.
func TestMarkerErasureFixtureRefusesVersionDeletes(t *testing.T) {
	fixture, client := newVersionedFixture(t)
	ctx := t.Context()
	store, err := blobstore.NewObjects(client, "kynotes", "eu", "org_a", t.TempDir(), 64)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte("version-delete mode")
	d := objectDigest(body)
	if err := store.Put(ctx, d, bytes.NewReader(body), int64(len(body))); err != nil {
		t.Fatal(err)
	}
	if err := store.Delete(ctx, d); err == nil {
		t.Fatal("a version delete succeeded under the hosted policy")
	}
	if err := store.Purge(ctx, nil); err == nil {
		t.Fatal("a version-deleting purge succeeded under the hosted policy")
	}
	if len(fixture.deniedDeletes()) == 0 {
		t.Fatal("the fixture saw no version delete")
	}
	fixture.mu.Lock()
	fixture.versionDeletes = nil // expected here; the cleanup check is for the hosted paths
	fixture.mu.Unlock()
}

// The runtime's GC, orphan sweep and org purge (offboarding's storage step) complete with
// marker erasure: the org is marked purged and nothing of it is readable, while the data
// versions stay for the bucket lifecycle.
func TestMarkerErasureGCSweepAndOrgPurgeComplete(t *testing.T) {
	db := runtimeDatabase(t)
	fixture, client := newVersionedFixture(t)
	dir := t.TempDir()
	hosted := storage.CellObjectStores(db, func(cell, org string) (*blobstore.Objects, error) {
		return blobstore.NewObjects(client, "kynotes", cell, org, dir, 64, blobstore.MarkerErasure())
	})
	ctx, now := t.Context(), time.Now()
	put := func(org, body string) string {
		d := objectDigest([]byte(body))
		if err := markerStore(t, client, org).Put(ctx, d, strings.NewReader(body), int64(len(body))); err != nil {
			t.Fatal(err)
		}
		return d
	}
	collected := put("org_a", "unreferenced for two hours")
	if _, err := db.Exec(`INSERT INTO blobs(org_id,digest,size_bytes,created_at,unreferenced_since) VALUES('org_a',?,26,'t',?)`, collected, now.Add(-2*time.Hour).Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := storage.RunObjectGCSlice(ctx, db, hosted, now, time.Hour, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := markerStore(t, client, "org_a").Stat(ctx, collected); ok {
		t.Fatal("GC left the collected blob readable")
	}

	abandoned, err := ids.Mint("ups")
	if err != nil {
		t.Fatal(err)
	}
	if err := markerStore(t, client, "org_a").PutPart(ctx, abandoned, 0, strings.NewReader("chunk"), 5); err != nil {
		t.Fatal(err)
	}
	key, _ := blobstore.UploadPartKey("kynotes", "eu", "org_a", abandoned, 0)
	fixture.mu.Lock()
	vs := fixture.versions[key]
	vs[len(vs)-1].at = now.Add(-2 * time.Hour)
	fixture.mu.Unlock()
	if n, err := storage.SweepOrphanObjects(ctx, db, hosted); err != nil || n != 1 {
		t.Fatalf("sweep: %d %v", n, err)
	}
	if current, data := fixture.counts(key); current != 0 || data != 1 {
		t.Fatalf("abandoned part: current=%d data=%d", current, data)
	}

	put("org_b", "offboarded org's blob")
	if err := markerStore(t, client, "org_b").PutPart(ctx, abandoned, 0, strings.NewReader("chunk"), 5); err != nil {
		t.Fatal(err)
	}
	kept := put("org_a", "kept by org_a")
	if _, err := db.Exec(`UPDATE orgs SET status='deleted' WHERE id='org_b'`); err != nil {
		t.Fatal(err)
	}
	purge := purgeWith(hosted)
	for range 2 { // the second run is past the late-PUT window
		if err := storage.PurgeDeletedOrgs(ctx, db, purge); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`UPDATE server_settings SET value='0' WHERE key='purge_fence:org_b'`); err != nil {
			t.Fatal(err)
		}
	}
	if purgedAt(t, db, "org_b") == "" {
		t.Fatal("org_b not marked purged")
	}
	prefix, _ := blobstore.OrgPrefix("kynotes", "us-east-2", "org_b")
	if current, data := fixture.counts(prefix); current != 0 || data != 2 {
		t.Fatalf("org_b after purge: current=%d data=%d, want 0 and 2 for the lifecycle", current, data)
	}
	if _, ok, _ := markerStore(t, client, "org_a").Stat(ctx, kept); !ok {
		t.Fatal("org_b's purge hid org_a's blob")
	}
	fixture.mu.Lock()
	for k := range fixture.versions {
		if !strings.HasPrefix(k, "kynotes/") {
			t.Errorf("%q is outside the app prefix", k)
		}
	}
	fixture.mu.Unlock()
}
