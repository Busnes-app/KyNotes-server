-- The browser sessions of a multi-tenant server that KyIdentity or the server ended on purpose, for 30 days
-- (storage.NoteEndedSessionsTx): the browser is told once, and removes its copy of the key. Only hashes,
-- of the session token and of the session, so a row outlives the person's. An expiry or a stopped organization writes none.
CREATE TABLE ended_sessions (
  token_hash TEXT PRIMARY KEY,
  mark TEXT NOT NULL,
  ended_at TEXT NOT NULL
);
CREATE INDEX idx_ended_sessions_at ON ended_sessions(ended_at);
