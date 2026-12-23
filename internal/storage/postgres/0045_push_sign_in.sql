-- A push subscription belongs to the sign-in that made it: it keeps that sign-in's names, since the
-- session's own row goes when it expires, and ends at ends_at, 30 days after the sign-in. One from
-- before this names no sign-in and ends 30 days after this update, unless a visit renews it.
-- Every old server, its reminder worker included, stops before the first new one starts: an old one ends
-- a sign-in without its subscription and sends without reading ends_at. The last statement is only a
-- safeguard if one runs anyway: a row it adds has already ended for the new servers, until the browser's
-- next visit renews it. It doesn't stop the old server's own sends.
ALTER TABLE web_push_subscriptions ADD COLUMN IF NOT EXISTS session_id TEXT NOT NULL DEFAULT '';
ALTER TABLE web_push_subscriptions ADD COLUMN IF NOT EXISTS sso_issuer TEXT NOT NULL DEFAULT '';
ALTER TABLE web_push_subscriptions ADD COLUMN IF NOT EXISTS sso_client_id TEXT NOT NULL DEFAULT '';
ALTER TABLE web_push_subscriptions ADD COLUMN IF NOT EXISTS sso_subject TEXT NOT NULL DEFAULT '';
ALTER TABLE web_push_subscriptions ADD COLUMN IF NOT EXISTS sso_sid TEXT NOT NULL DEFAULT '';
ALTER TABLE web_push_subscriptions ADD COLUMN IF NOT EXISTS sso_issued_at BIGINT NOT NULL DEFAULT 0;
ALTER TABLE web_push_subscriptions ADD COLUMN IF NOT EXISTS ends_at TEXT NOT NULL DEFAULT to_char((now() AT TIME ZONE 'UTC')+interval '30 days','YYYY-MM-DD"T"HH24:MI:SS"Z"');
ALTER TABLE web_push_subscriptions ALTER COLUMN ends_at SET DEFAULT '1970-01-01T00:00:00Z';
