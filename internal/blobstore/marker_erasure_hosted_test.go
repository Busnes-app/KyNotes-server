package blobstore_test

import (
	"bytes"
	"context"
	"net"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"testing"

	shareds3 "github.com/Busnes-app/ky-primitives/s3"
	"github.com/Busnes-app/kynotes-server/internal/blobstore"
	"github.com/Busnes-app/kynotes-server/internal/ids"
)

// TestMarkerErasureHostedPolicy runs marker erasure against a disposable versioned store whose
// app key has the hosted policy (.github/ci/hosted-app-policy.json mirrors ky-kubernetes
// cell/backup/policies/app.json: s3:DeleteObjectVersion denied). The admin key reads versions and
// stands in for the bucket lifecycle. CI object-store and Major use MinIO.
func TestMarkerErasureHostedPolicy(t *testing.T) {
	endpoint := os.Getenv("KY_TEST_S3_HOSTED_ENDPOINT")
	if endpoint == "" {
		t.Skip("set KY_TEST_S3_HOSTED_* for the disposable store with the hosted app policy")
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "http" || !net.ParseIP(u.Hostname()).IsLoopback() {
		t.Fatal("integration fixture must be loopback HTTP, never a live store")
	}
	proxy := httptest.NewTLSServer(httputil.NewSingleHostReverseProxy(u))
	defer proxy.Close()
	client := func(access, secret string) *shareds3.Client {
		c, err := shareds3.New(shareds3.Config{Endpoint: proxy.URL, Bucket: os.Getenv("KY_TEST_S3_HOSTED_BUCKET"), Region: "us-east-1", AccessKey: access, SecretKey: secret, HTTP: proxy.Client()})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	app := client(os.Getenv("KY_TEST_S3_HOSTED_APP_ACCESS_KEY"), os.Getenv("KY_TEST_S3_HOSTED_APP_SECRET_KEY"))
	admin := client(os.Getenv("KY_TEST_S3_HOSTED_ADMIN_ACCESS_KEY"), os.Getenv("KY_TEST_S3_HOSTED_ADMIN_SECRET_KEY"))
	org, err := ids.Mint("org")
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	prefix, _ := blobstore.OrgPrefix("kynotes", "us-east-2", org)
	t.Cleanup(func() { _ = admin.DeletePrefix(context.Background(), prefix) })
	open := func(opts ...blobstore.Option) *blobstore.Objects {
		s, err := blobstore.NewObjects(app, "kynotes", "us-east-2", org, t.TempDir(), 64, opts...)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	hosted, plain := open(blobstore.MarkerErasure()), open()
	// versions counts data versions and readable objects under p, as the lifecycle sees them.
	versions := func(p string) (data, current int) {
		t.Helper()
		for cursor := (shareds3.VersionCursor{}); ; {
			page, err := admin.ListObjectVersions(ctx, p, cursor)
			if err != nil {
				t.Fatal(err)
			}
			for _, v := range page.Objects {
				if !v.DeleteMarker {
					data++
					if v.IsLatest {
						current++
					}
				}
			}
			if page.Next == (shareds3.VersionCursor{}) {
				return data, current
			}
			cursor = page.Next
		}
	}
	body := []byte("hosted ciphertext")
	d := objectDigest(body)
	if err := hosted.Put(ctx, d, bytes.NewReader(body), int64(len(body))); err != nil {
		t.Fatal(err)
	}
	key, _ := blobstore.BlobKey("kynotes", "us-east-2", org, d)
	// The policy holds: version-delete mode cannot erase under the app key.
	if err := plain.Delete(ctx, d); err == nil {
		t.Fatal("the app key deleted a version: the fixture lacks the hosted deny")
	}
	if err := hosted.Delete(ctx, d); err != nil {
		t.Fatal("marker delete:", err)
	}
	if data, current := versions(key); data != 1 || current != 0 {
		t.Fatalf("after Delete: data=%d current=%d, want 1 and 0", data, current)
	}
	upload, err := ids.Mint("ups")
	if err != nil {
		t.Fatal(err)
	}
	for i := range int64(2) {
		if err := hosted.PutPart(ctx, upload, i, strings.NewReader("chunk"), 5); err != nil {
			t.Fatal(err)
		}
	}
	if err := hosted.DeletePartsFrom(ctx, upload, 1); err != nil {
		t.Fatal("part tail:", err)
	}
	if err := hosted.DeleteParts(ctx, upload); err != nil {
		t.Fatal("parts:", err)
	}
	if err := hosted.Put(ctx, d, bytes.NewReader(body), int64(len(body))); err != nil {
		t.Fatal("re-store:", err)
	}
	for range 2 {
		if err := hosted.Purge(ctx); err != nil {
			t.Fatal("purge:", err)
		}
	}
	if data, current := versions(prefix); data != 4 || current != 0 {
		t.Fatalf("after Purge: data=%d current=%d, want 4 left for the lifecycle and 0 readable", data, current)
	}
}
