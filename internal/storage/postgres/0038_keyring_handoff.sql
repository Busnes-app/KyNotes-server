-- App keyring handoff, as SQLite's 0038_keyring_handoff.sql.
CREATE TABLE sso_keyring_bindings (session_id TEXT PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE, binding TEXT NOT NULL, delivered BIGINT NOT NULL CHECK(delivered IN (0,1)), expires_at BIGINT NOT NULL);
CREATE TABLE sso_key_setup (session_id TEXT PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE, expires_at BIGINT NOT NULL);
