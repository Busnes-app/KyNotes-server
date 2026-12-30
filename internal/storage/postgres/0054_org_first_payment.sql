-- When the org first paid, in unix seconds, as KyIdentity says it; 0 until it has. Written once: public links
-- depend on it (storage.PublicLinksOff).
ALTER TABLE orgs ADD COLUMN IF NOT EXISTS first_payment_at BIGINT NOT NULL DEFAULT 0;
-- The revision KyIdentity last told the payment state with. Behind the org's own revision it says that a server
-- from before these columns, or a KyIdentity that doesn't tell it yet, moved the org on: the list is read again.
ALTER TABLE orgs ADD COLUMN IF NOT EXISTS payment_revision BIGINT NOT NULL DEFAULT 0;
