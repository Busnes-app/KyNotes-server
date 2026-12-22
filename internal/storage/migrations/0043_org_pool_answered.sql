-- As PostgreSQL's 0043_org_pool_answered.sql.
ALTER TABLE org_pool ADD COLUMN answered_seq INTEGER NOT NULL DEFAULT 0;
