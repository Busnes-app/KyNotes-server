-- As PostgreSQL's 0054_org_first_payment.sql.
ALTER TABLE orgs ADD COLUMN first_payment_at BIGINT NOT NULL DEFAULT 0;
ALTER TABLE orgs ADD COLUMN payment_revision BIGINT NOT NULL DEFAULT 0;
