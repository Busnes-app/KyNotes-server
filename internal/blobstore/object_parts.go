package blobstore

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	shareds3 "github.com/Busnes-app/ky-primitives/s3"
)

// ErrPartMissing is a part that the storage, which answers otherwise, does not have.
var ErrPartMissing = errors.New("upload part missing")

// partErr tells a part that is gone from a bucket that is: both are a 404.
func (s *Objects) partErr(ctx context.Context, id, key string, err error) error {
	if !errors.Is(err, shareds3.ErrNotFound) {
		return err
	}
	prefix, prefixErr := s.partPrefix(id)
	if prefixErr != nil {
		return prefixErr
	}
	keys, listErr := s.listKeys(ctx, prefix)
	if listErr != nil {
		return listErr
	}
	if slices.Contains(keys, key) {
		return shareds3.ErrFailure // it is there after all
	}
	return fmt.Errorf("%w: %w", ErrPartMissing, err)
}

// PutPart writes one complete chunk under the org/upload/index key, once: a part is never replaced, so
// a write that arrives late, after its caller gave up, changes nothing. The same bytes again
// succeed; other bytes are ErrDigestMismatch. Parts go only with their upload (DeleteParts).
func (s *Objects) PutPart(ctx context.Context, id string, index int64, body io.Reader, size int64) error {
	ctx, cancel := context.WithTimeout(ctx, putDeadline)
	defer cancel()
	key, err := UploadPartKey(s.app, s.cell, s.org, id, index)
	if err != nil {
		return err
	}
	if size <= 0 || size > s.maxBytes {
		return os.ErrInvalid
	}
	file, err := s.snapshot(ctx, body, size, "")
	if err != nil {
		return err
	}
	defer file.Close()
	if _, err = s.client.PutIfAbsent(ctx, key, file, size); !errors.Is(err, shareds3.ErrAlreadyExists) {
		return err
	}
	old, _, err := s.openKey(ctx, key, "")
	if err != nil {
		return err
	}
	if old.digest != file.digest {
		return errors.Join(ErrDigestMismatch, old.Close())
	}
	return old.Close()
}

func (s *Objects) OpenPart(ctx context.Context, id string, index int64) (io.ReadSeekCloser, int64, error) {
	key, err := UploadPartKey(s.app, s.cell, s.org, id, index)
	if err != nil {
		return nil, 0, err
	}
	part, size, err := s.openKey(ctx, key, "")
	if err != nil {
		return nil, 0, s.partErr(ctx, id, key, err)
	}
	return part, size, nil
}

// AssembleParts verifies exact part sizes/order and the optional final ciphertext digest
// into one bounded private stream. No live part is removed before the final DB commit.
func (s *Objects) AssembleParts(ctx context.Context, id string, totalBytes, chunkBytes int64, expected string) (io.ReadSeekCloser, string, error) {
	if _, err := UploadPartKey(s.app, s.cell, s.org, id, 0); err != nil {
		return nil, "", err
	}
	if totalBytes <= 0 || totalBytes > s.maxBytes || chunkBytes <= 0 || chunkBytes > s.maxBytes {
		return nil, "", os.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, "", err
	}
	file, err := os.CreateTemp(s.scratch, ".kynotes-object-")
	if err != nil {
		return nil, "", err
	}
	private := &privateObject{file: file, path: file.Name()}
	keep := false
	defer func() {
		if !keep {
			_ = private.Close()
		}
	}()
	hash := sha256.New()
	for offset, index := int64(0), int64(0); offset < totalBytes; index++ {
		size := totalBytes - offset
		if size > chunkBytes {
			size = chunkBytes
		}
		key, _ := UploadPartKey(s.app, s.cell, s.org, id, index) // org/id validated above; index is nonnegative
		body, meta, err := s.client.Get(ctx, key, "")
		if err != nil {
			return nil, "", s.partErr(ctx, id, key, err)
		}
		if meta.Size != size {
			body.Close()
			return nil, "", ErrCorruptBlob
		}
		n, copyErr := io.Copy(io.MultiWriter(file, hash), io.LimitReader(body, size+1))
		closeErr := body.Close()
		if ctx.Err() != nil {
			return nil, "", ctx.Err()
		}
		if copyErr != nil {
			return nil, "", copyErr
		}
		if closeErr != nil {
			return nil, "", closeErr
		}
		if n != size {
			return nil, "", ErrCorruptBlob
		}
		offset += n
	}
	digest := hex.EncodeToString(hash.Sum(nil))
	if expected != "" && digest != expected {
		return nil, "", ErrDigestMismatch
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return nil, "", err
	}
	private.digest = digest
	keep = true
	return private, digest, nil
}

func (s *Objects) partPrefix(id string) (string, error) {
	key, err := UploadPartKey(s.app, s.cell, s.org, id, 0)
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(key, "0"), nil
}

// DeleteParts runs after finalize commit, cancellation or expiry, under the upload lock.
func (s *Objects) DeleteParts(ctx context.Context, id string) error {
	prefix, err := s.partPrefix(id)
	if err != nil {
		return err
	}
	return s.erasePrefix(ctx, prefix, nil)
}
