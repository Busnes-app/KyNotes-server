package blobstore_test

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"testing"

	shareds3 "github.com/Busnes-app/ky-primitives/s3"
	"github.com/Busnes-app/kynotes-server/internal/blobstore"
	"github.com/Busnes-app/kynotes-server/internal/ids"
)

func TestAppPrefixValidation(t *testing.T) {
	for _, ok := range []string{"kynotes", "kydrive", "ky-notes.2", "a"} {
		if !blobstore.ValidAppPrefix(ok) {
			t.Error("refused", ok)
		}
	}
	for _, bad := range []string{"", "/kynotes", "kynotes/", "ky/notes", "..", "ky..notes", ".kynotes", "-x", "KyNotes", "ky notes", strings.Repeat("a", 64)} {
		if blobstore.ValidAppPrefix(bad) {
			t.Error("accepted", bad)
		}
		if _, err := blobstore.OrgPrefix(bad, "eu", "org_a"); err == nil {
			t.Error("OrgPrefix accepted", bad)
		}
	}
	if got, _ := blobstore.OrgPrefix("kynotes", "eu", "org_a"); got != "kynotes/cells/eu/orgs/org_a/" {
		t.Fatal(got)
	}
}

// Two apps keep the same org and cell in one bucket. Purging the org in KyNotes must leave
// the other app's objects, and a pre-prefix app's unprefixed keys, untouched.
func TestPurgeLeavesAnotherAppsObjectsInASharedBucket(t *testing.T) {
	t.Run("fixture", func(t *testing.T) {
		_, client := newObjectFixture(t)
		sharedBucketPurge(t, client)
	})
	t.Run("versioned S3", func(t *testing.T) {
		cfg, _ := blobstore.VersionedS3(t)
		client, err := shareds3.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		sharedBucketPurge(t, client)
	})
}

func sharedBucketPurge(t *testing.T, client *shareds3.Client) {
	dir := t.TempDir()
	open := func(app string) *blobstore.Objects {
		store, err := blobstore.NewObjects(client, app, "eu", "org_a", dir, 64)
		if err != nil {
			t.Fatal(err)
		}
		return store
	}
	notes, drive := open("kynotes"), open("kydrive")
	body := []byte("opaque ciphertext")
	digest := objectDigest(body)
	upload, err := ids.Mint("ups")
	if err != nil {
		t.Fatal(err)
	}
	legacy := "cells/eu/orgs/org_a/blobs/" + digest[:2] + "/" + digest[2:4] + "/" + digest
	t.Cleanup(func() {
		ctx := context.Background() // t.Context is already cancelled here
		_ = drive.Purge(ctx, nil)
		_ = notes.Purge(ctx, nil)
		_ = client.DeleteAllVersions(ctx, legacy)
	})
	for _, store := range []*blobstore.Objects{notes, drive} {
		if err := store.Put(t.Context(), digest, bytes.NewReader(body), int64(len(body))); err != nil {
			t.Fatal(err)
		}
		if err := store.PutPart(t.Context(), upload, 0, bytes.NewReader(body), int64(len(body))); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := client.Put(t.Context(), legacy, bytes.NewReader(body), int64(len(body))); err != nil {
		t.Fatal(err)
	}
	if err := notes.Purge(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	if _, exists, err := notes.Stat(t.Context(), digest); err != nil || exists {
		t.Fatal("purge kept KyNotes' own blob", err)
	}
	if _, exists, err := drive.Stat(t.Context(), digest); err != nil || !exists {
		t.Fatal("KyNotes' purge deleted another app's blob", err)
	}
	if digests, err := drive.ListDigests(t.Context()); err != nil || !slices.Equal(digests, []string{digest}) {
		t.Fatal("another app's listing changed", digests, err)
	}
	if part, _, err := drive.OpenPart(t.Context(), upload, 0); err != nil {
		t.Fatal("KyNotes' purge deleted another app's upload part", err)
	} else {
		_ = part.Close()
	}
	if _, err := client.Head(t.Context(), legacy, ""); err != nil {
		t.Fatal("KyNotes' purge deleted an unprefixed key", err)
	}
}
