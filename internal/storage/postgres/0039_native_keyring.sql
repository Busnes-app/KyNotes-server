-- Native Android keyring sign-in, as SQLite's 0039_native_keyring.sql.
ALTER TABLE devices ADD COLUMN sso_issuer TEXT NOT NULL DEFAULT '';
ALTER TABLE devices ADD COLUMN sso_client_id TEXT NOT NULL DEFAULT '';
ALTER TABLE devices ADD COLUMN sso_subject TEXT NOT NULL DEFAULT '';
ALTER TABLE devices ADD COLUMN sso_sid TEXT NOT NULL DEFAULT '';
ALTER TABLE devices ADD COLUMN sso_issued_at BIGINT NOT NULL DEFAULT 0;
ALTER TABLE devices ADD COLUMN expires_at TEXT NOT NULL DEFAULT '';
ALTER TABLE devices ADD COLUMN hard_expires_at TEXT NOT NULL DEFAULT '';
CREATE INDEX devices_sso_scope ON devices(sso_issuer,sso_client_id,sso_sid,sso_subject) WHERE sso_issuer<>'';
CREATE TABLE sso_native_flows (state TEXT PRIMARY KEY, nonce TEXT NOT NULL, code_challenge TEXT NOT NULL, keyring_pk_hash TEXT NOT NULL, redirect_uri TEXT NOT NULL, prefix_leaf TEXT NOT NULL, prefix_mid TEXT NOT NULL, prefix_agg TEXT NOT NULL, created_at BIGINT NOT NULL, expires_at BIGINT NOT NULL);
CREATE INDEX sso_native_flows_leaf ON sso_native_flows(prefix_leaf);
CREATE INDEX sso_native_flows_mid ON sso_native_flows(prefix_mid);
CREATE INDEX sso_native_flows_agg ON sso_native_flows(prefix_agg);
CREATE INDEX sso_native_flows_expiry ON sso_native_flows(expires_at);
CREATE TABLE sso_device_keyring_bindings (device_id TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE, binding TEXT NOT NULL, delivered BIGINT NOT NULL CHECK(delivered IN (0,1)), expires_at BIGINT NOT NULL);
CREATE TABLE sso_device_key_setup (device_id TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE, expires_at BIGINT NOT NULL);
