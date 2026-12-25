-- A person's own signed note about who sealed this envelope for them: the sender's public key, for a new
-- browser of theirs once the sender is gone. NULL until one of their browsers has opened the envelope.
ALTER TABLE key_envelopes ADD COLUMN IF NOT EXISTS sender_note BYTEA;
