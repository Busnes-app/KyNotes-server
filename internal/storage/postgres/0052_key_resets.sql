-- When the member last reset their own encryption key: the newest three times (RFC 3339, UTC), oldest first,
-- separated by spaces. Three is the limit of a day (identityResetsPerDay); stewards see the last one.
-- Filled from the audit records, which no rule reads for this any more.
ALTER TABLE users ADD COLUMN key_resets TEXT NOT NULL DEFAULT '';
UPDATE users SET key_resets=r.times FROM (
  SELECT user_id,string_agg(created_at,' ' ORDER BY created_at) AS times FROM (
    SELECT user_id,created_at,row_number() OVER (PARTITION BY user_id ORDER BY created_at DESC) AS n FROM audit_events
    WHERE event='identity.create' AND outcome='success' AND reason_code LIKE '%,reset%') a
  WHERE n<=3 GROUP BY user_id) r
WHERE users.id=r.user_id;
