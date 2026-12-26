-- The secret keys of the hashes in replica_rates and replica_lockouts, one per UTC day (storage.stateKeys).
-- UNLOGGED: the contents are in no write-ahead log, base backup or standby, and BackupPostgres leaves
-- unlogged tables out, so no backup holds a key beside the hashes made with it.
CREATE UNLOGGED TABLE replica_hash_keys(day BIGINT PRIMARY KEY, key BYTEA NOT NULL);
-- The day a row was last written: it goes with that day's key, also when it never locked.
ALTER TABLE replica_lockouts ADD COLUMN key_day BIGINT NOT NULL DEFAULT floor(extract(epoch FROM clock_timestamp())/86400)::bigint;
-- ReleaseLockout finds its row by generation, after every right password.
CREATE INDEX replica_lockouts_generation ON replica_lockouts(generation);
