-- KyIdentity's "export" for the org: its people may sign in to export while its plan is paused.
ALTER TABLE orgs ADD COLUMN IF NOT EXISTS export_open BIGINT NOT NULL DEFAULT 0 CHECK(export_open IN (0,1));
