-- A push subscription belongs to the sign-in that made it: it keeps that sign-in's names, since the
-- session's own row goes when it expires, and ends at ends_at, 30 days after the sign-in. One from
-- before this names no sign-in and ends 30 days after this update, unless a visit renews it.
-- ends_at needs no default date here, unlike on PostgreSQL: one server at a time runs on a SQLite file
-- (storage.LockDirectory), and an older version refuses the newer schema (storage.ErrSchemaNewer), so no
-- older writer adds a row after this.
ALTER TABLE web_push_subscriptions ADD COLUMN session_id TEXT NOT NULL DEFAULT '';
ALTER TABLE web_push_subscriptions ADD COLUMN sso_issuer TEXT NOT NULL DEFAULT '';
ALTER TABLE web_push_subscriptions ADD COLUMN sso_client_id TEXT NOT NULL DEFAULT '';
ALTER TABLE web_push_subscriptions ADD COLUMN sso_subject TEXT NOT NULL DEFAULT '';
ALTER TABLE web_push_subscriptions ADD COLUMN sso_sid TEXT NOT NULL DEFAULT '';
ALTER TABLE web_push_subscriptions ADD COLUMN sso_issued_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE web_push_subscriptions ADD COLUMN ends_at TEXT NOT NULL DEFAULT '';
UPDATE web_push_subscriptions SET ends_at=strftime('%Y-%m-%dT%H:%M:%SZ','now','+30 days');
