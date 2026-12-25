Added

- Multi-tenant: people for a shared notebook are now chosen by name. In **New team notebook** and **Add
  person**, type the start of a name or an email address and choose the person; KyIdentity names the people
  of the organization who may use KyNotes (new route `GET /api/v1/suite/people`, 60 searches a minute for
  each account). Somebody who has never opened KyNotes is listed with a note that they have to do so once
  first. A user ID (their Settings shows it) still works. No configuration or schema change.
