package blobstore

import "time"

// SetPutDeadline shortens the put deadline for one test.
func SetPutDeadline(d time.Duration) (restore func()) {
	old := putDeadline
	putDeadline = d
	return func() { putDeadline = old }
}

// VersionedS3 is the disposable versioned S3 server CI starts (KY_TEST_S3_*), for external tests.
var VersionedS3 = versionedS3
