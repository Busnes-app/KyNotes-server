-- App keyring handoff (hosted only): the single-use 60 s binding recorded at the SSO callback, and the
-- 60 s single-use first-key allowance a claimed, delivered binding grants. Additive; empty in single mode.
CREATE TABLE sso_keyring_bindings (
 session_id TEXT PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,
 binding TEXT NOT NULL,
 delivered INTEGER NOT NULL CHECK(delivered IN (0,1)),
 expires_at INTEGER NOT NULL
);
CREATE TABLE sso_key_setup (
 session_id TEXT PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,
 expires_at INTEGER NOT NULL
);
