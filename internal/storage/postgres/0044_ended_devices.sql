-- A native device whose row went with its deleted account or organization, by the hash of its secret,
-- so the app is still told device_revoked and erases its copy. No device, person or org is named, only
-- the day it ended; the row goes after storage.EndedDeviceKeep.
CREATE TABLE IF NOT EXISTS ended_devices (secret_hash TEXT PRIMARY KEY, ended_on TEXT NOT NULL);
