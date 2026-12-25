-- As PostgreSQL's 0049_org_export.sql.
ALTER TABLE orgs ADD COLUMN export_revision BIGINT NOT NULL DEFAULT 0;
