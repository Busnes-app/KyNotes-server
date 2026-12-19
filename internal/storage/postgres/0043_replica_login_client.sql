ALTER TABLE replica_logins ADD COLUMN IF NOT EXISTS client_hash TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS replica_logins_client ON replica_logins(client_hash, expires_at);
