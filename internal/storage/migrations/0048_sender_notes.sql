-- As PostgreSQL's 0048_sender_notes.sql.
ALTER TABLE key_envelopes ADD COLUMN sender_note BLOB;
