-- KyIdentity's "export" for the org: its people may sign in to export while its plan is paused. It holds the
-- revision that said so, and counts only while that is the org's: a server from before this column, polling in a
-- rolling update, moves the revision on without it.
ALTER TABLE orgs ADD COLUMN IF NOT EXISTS export_revision BIGINT NOT NULL DEFAULT 0;
