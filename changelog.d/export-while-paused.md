Changed

- People of an organization whose plan is paused can sign in to read and save their notes, as they already can while its deletion is scheduled (multi-tenant installations). KyIdentity decides who may; the sign-in changes nothing and lasts one hour. It ends at once when KyIdentity sends its logout for an organization that isn't active. The page says whether the plan is paused or the organization is due for deletion. Phones stay closed during a pause and keep their notes.

  Database migration 0049 adds one column to the list of organizations. The first poll after the update reads that list once from the start. A server of the previous version can run beside the new one. Works with every KyIdentity; one that doesn't yet name paused organizations open for export keeps today's behaviour. No configuration change.
- An export that loses its access on the way (401 or 403) saves no file and says so, instead of a file without the rest. Everything else that can't be read is still left out and counted.
