-- A push subscription belongs to the sign-in that made it: it keeps that sign-in's names, since the
-- session's own row goes when it expires, and ends at ends_at, 30 days after the sign-in. One that names
-- no sign-in, as every one from before this, has ended already: a KyIdentity logout could not find it. The
-- browser's next signed-in visit renews it.
-- Every old server, its reminder worker included, stops before the first new one starts: an old one ends
-- a sign-in without its subscription and sends without reading ends_at.
ALTER TABLE web_push_subscriptions ADD COLUMN IF NOT EXISTS session_id TEXT NOT NULL DEFAULT '';
ALTER TABLE web_push_subscriptions ADD COLUMN IF NOT EXISTS sso_issuer TEXT NOT NULL DEFAULT '';
ALTER TABLE web_push_subscriptions ADD COLUMN IF NOT EXISTS sso_client_id TEXT NOT NULL DEFAULT '';
ALTER TABLE web_push_subscriptions ADD COLUMN IF NOT EXISTS sso_subject TEXT NOT NULL DEFAULT '';
ALTER TABLE web_push_subscriptions ADD COLUMN IF NOT EXISTS sso_sid TEXT NOT NULL DEFAULT '';
ALTER TABLE web_push_subscriptions ADD COLUMN IF NOT EXISTS sso_issued_at BIGINT NOT NULL DEFAULT 0;
ALTER TABLE web_push_subscriptions ADD COLUMN IF NOT EXISTS ends_at TEXT NOT NULL DEFAULT '';
