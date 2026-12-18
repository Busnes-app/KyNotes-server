CREATE TABLE IF NOT EXISTS replica_blob_publishes (
 org_id TEXT NOT NULL,
 digest TEXT NOT NULL,
 lease_id TEXT NOT NULL,
 expires_at BIGINT NOT NULL,
 PRIMARY KEY(org_id, digest, lease_id)
);
CREATE INDEX IF NOT EXISTS replica_blob_publishes_expiry ON replica_blob_publishes(expires_at);
