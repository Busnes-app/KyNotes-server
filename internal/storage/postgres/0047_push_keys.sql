-- The SHA-256 of a push subscription's keys, by which a browser shows that it holds the subscription when
-- another account signs in there. A row without one stays with its account; that account's next visit fills it.
ALTER TABLE web_push_subscriptions ADD COLUMN IF NOT EXISTS keys_hash TEXT NOT NULL DEFAULT '';
