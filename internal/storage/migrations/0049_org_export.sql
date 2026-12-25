-- As PostgreSQL's 0049_org_export.sql.
ALTER TABLE orgs ADD COLUMN export_open INTEGER NOT NULL DEFAULT 0 CHECK(export_open IN (0,1));
