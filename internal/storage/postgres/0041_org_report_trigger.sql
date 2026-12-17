-- Avoid waking the storage reporter every second on tiny upward edits when the org still has
-- ample grant headroom: clamp report_after to attempted_at+60s instead of resetting it to 0.
-- Downward edits, half-spent headroom, missing/zero grants, and non-org_usage charges still
-- wake the reporter immediately (report_after = 0).
CREATE OR REPLACE FUNCTION dirty_org_usage() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
 p RECORD;
 retry_us BIGINT;
BEGIN
 IF NEW.bytes < OLD.bytes THEN
  NEW.report_after := 0;
  RETURN NEW;
 END IF;
 SELECT reported_bytes, ceiling_bytes, attempted_at INTO p FROM org_pool WHERE org_id = NEW.org_id;
 IF NOT FOUND OR p.attempted_at = '' OR p.ceiling_bytes <= p.reported_bytes
    OR OLD.bytes < p.reported_bytes
    OR (NEW.bytes - p.reported_bytes) >= (p.ceiling_bytes - p.reported_bytes + 1) / 2 THEN
  NEW.report_after := 0;
  RETURN NEW;
 END IF;
 retry_us := floor(extract(epoch FROM p.attempted_at::timestamptz) * 1000000)::bigint + 60000000;
 IF NEW.report_after > retry_us THEN
  NEW.report_after := retry_us;
 END IF;
 RETURN NEW;
END $$;
