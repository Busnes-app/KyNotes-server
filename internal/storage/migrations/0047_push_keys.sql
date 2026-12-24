-- As PostgreSQL's 0047_push_keys.sql.
ALTER TABLE web_push_subscriptions ADD COLUMN keys_hash TEXT NOT NULL DEFAULT '';
