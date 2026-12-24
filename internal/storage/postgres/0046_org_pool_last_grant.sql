-- The last answer to a storage report, which counts for 24 hours while KyIdentity doesn't answer.
-- ceiling_bytes can't say it: each report lowers that to what may grow until its own answer.
-- granted_at and sent_at are the database's unix seconds: when the answered report and the latest one were
-- sent. granted_at 0 is "no answer that counts". granted_seq is the answer's seq: a server from before these
-- columns moves answered_seq alone, and its rows keep the rule of then (ceiling_bytes until expires_at).
ALTER TABLE org_pool ADD COLUMN IF NOT EXISTS granted_bytes BIGINT NOT NULL DEFAULT 0;
ALTER TABLE org_pool ADD COLUMN IF NOT EXISTS granted_at BIGINT NOT NULL DEFAULT 0;
ALTER TABLE org_pool ADD COLUMN IF NOT EXISTS granted_seq BIGINT NOT NULL DEFAULT 0;
ALTER TABLE org_pool ADD COLUMN IF NOT EXISTS sent_at BIGINT NOT NULL DEFAULT 0;
