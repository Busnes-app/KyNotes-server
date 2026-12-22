-- The seq of the last storage report whose answer was installed. A row whose seq differs has a
-- report with no answer, which the reporter sends again: at once after a restart, since the
-- process that sent it may have died with the answer. Rows from before this column count as
-- unanswered and are reported once.
ALTER TABLE org_pool ADD COLUMN IF NOT EXISTS answered_seq BIGINT NOT NULL DEFAULT 0;
