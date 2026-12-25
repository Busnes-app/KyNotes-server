-- As PostgreSQL's 0050_ended_sessions.sql.
CREATE TABLE ended_sessions (
  token_hash TEXT PRIMARY KEY,
  mark TEXT NOT NULL,
  ended_at TEXT NOT NULL
);
CREATE INDEX idx_ended_sessions_at ON ended_sessions(ended_at);
CREATE INDEX idx_sessions_hard_expiry ON sessions(hard_expires_at);
