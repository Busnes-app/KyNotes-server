-- A push subscription belongs to the sign-in that made it: it keeps that sign-in's names, since the
-- session's own row goes when it expires, and ends at ends_at, 30 days after the sign-in. One from
-- before this names no sign-in and ends 30 days after this update, unless a visit renews it.
-- An older replica that writes one while the update rolls out names no sign-in either, so that one has
-- ended already: nothing is sent to it until the browser's next visit renews it.
ALTER TABLE web_push_subscriptions ADD COLUMN IF NOT EXISTS session_id TEXT NOT NULL DEFAULT '';
ALTER TABLE web_push_subscriptions ADD COLUMN IF NOT EXISTS sso_issuer TEXT NOT NULL DEFAULT '';
ALTER TABLE web_push_subscriptions ADD COLUMN IF NOT EXISTS sso_client_id TEXT NOT NULL DEFAULT '';
ALTER TABLE web_push_subscriptions ADD COLUMN IF NOT EXISTS sso_subject TEXT NOT NULL DEFAULT '';
ALTER TABLE web_push_subscriptions ADD COLUMN IF NOT EXISTS sso_sid TEXT NOT NULL DEFAULT '';
ALTER TABLE web_push_subscriptions ADD COLUMN IF NOT EXISTS sso_issued_at BIGINT NOT NULL DEFAULT 0;
ALTER TABLE web_push_subscriptions ADD COLUMN IF NOT EXISTS ends_at TEXT NOT NULL DEFAULT to_char((now() AT TIME ZONE 'UTC')+interval '30 days','YYYY-MM-DD"T"HH24:MI:SS"Z"');
ALTER TABLE web_push_subscriptions ALTER COLUMN ends_at SET DEFAULT '1970-01-01T00:00:00Z';
