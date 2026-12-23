-- A push subscription belongs to the sign-in that made it: it keeps that sign-in's names, since the
-- session's own row goes when it expires, and ends at ends_at, 30 days after the sign-in. One that names
-- no sign-in, as every one from before this, has ended already: a KyIdentity logout could not find it. The
-- browser's next signed-in visit renews it.
ALTER TABLE web_push_subscriptions ADD COLUMN session_id TEXT NOT NULL DEFAULT '';
ALTER TABLE web_push_subscriptions ADD COLUMN sso_issuer TEXT NOT NULL DEFAULT '';
ALTER TABLE web_push_subscriptions ADD COLUMN sso_client_id TEXT NOT NULL DEFAULT '';
ALTER TABLE web_push_subscriptions ADD COLUMN sso_subject TEXT NOT NULL DEFAULT '';
ALTER TABLE web_push_subscriptions ADD COLUMN sso_sid TEXT NOT NULL DEFAULT '';
ALTER TABLE web_push_subscriptions ADD COLUMN sso_issued_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE web_push_subscriptions ADD COLUMN ends_at TEXT NOT NULL DEFAULT '';
