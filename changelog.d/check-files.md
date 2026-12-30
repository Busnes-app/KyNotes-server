Added

- Hosted servers have a read-only command, `kynotes-server check-files`, that lists files the database expects but the object store lacks, by organization ID and digest. It works on a restored database with a copy of the bucket and ends with a non-zero exit code when a file is missing. See `docs/RESTORE.md`.
