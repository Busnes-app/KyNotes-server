# Changelog

## Unreleased

- Multi-tenant: in an organization that is due for deletion, people can now read and export their notes in any browser. The sign-in KyIdentity allows for this opens the encryption key the account already has; it can never make or change one, and the page is read-only and says why. A browser that didn't have the key already keeps none of it: the key is gone with the page, and a reload signs in again. A browser that was signed in before offers **Sign in again**. `GET /api/v1/auth/session` has `exportOnly: true` for such a sign-in.

- A section or group that another device changed first now shows that version and says so, and the change can be made again; one that another device deleted says that. Deleting a page, section or group also deletes its unsent edits in this browser.

- Keys for many members (8 MiB) and share links (12 MiB of content, just over 16 MiB as a request) now have their own request limits, also where `server.max_request_bytes` (1 MiB) is lower. They count only for somebody the request's route lets in; four larger requests at a time at most, one per account, are held in memory. A reverse proxy in front of KyNotes needs room for 17 MiB: nginx, for example, stops at 1 MiB unless `client_max_body_size` says otherwise.

- An app that removes an attachment from a page can now name the page's version that no longer shows it (`DELETE /api/v1/objects/{id}/attachments/{attachmentId}?objectVersion=N`). Gone from its last page, the attachment then frees its storage at once, and its file is deleted after the usual retention; until then, linking it to a page again brings it back. If the page has changed since or has an open conflict, the answer is 409 `version_conflict` and nothing changes. Without a version only the link ends, as before.

- Multi-tenant: when KyIdentity erases a person for good, their shared notebooks pass to somebody who can sign in, if
  there is anybody, then to somebody whose account is paused. A disabled person gets one only when nobody else is left.

- The number of mentions covers the notebooks somebody is a member of now.

- Multi-tenant: the clean-up of the object storage also runs for an organization that has KyNotes switched off, and deletes only what nothing refers to any more. Everything saved stays for the day it is switched on again.

- Attachments now carry the SHA-256 of their sealed content inside their encrypted details, and the page refuses a download that doesn't match it. Attachments uploaded before have none and open as before. For the Android app, the answer about a colleague's encryption key (`GET /api/v1/users/{id}/identity`) also names the organization (`orgId`), and the app's sign-in (`POST /api/v1/auth/native/oidc/exchange`) the account's `username`. No configuration or schema change.

- Multi-tenant: one person's slow request no longer holds up others. A paired phone's requests wait for nobody else's save, and its limit of 10 wrong secrets now counts attempts at the same moment on every replica in turn, with a share of the places for each organization and device. While KyNotes waits for KyIdentity (the app list, a logout, the organization of a new sign-in) or for the object storage (uploads, saves), the request holds neither a request slot nor a database connection. The app list asks KyIdentity once per person at a time, gives up after 3 seconds and tries again 10 seconds after a failure. A passing storage error no longer ends an upload as "too large" or "digest mismatch": it is answered 503, and the same request can be sent again. An upload whose stored part is gone ends at once with 410 and the browser sends the file as a new one, and a stored file that was damaged is replaced by the next upload of the same bytes. If a server stops in the middle of an upload, that upload can go on after at most 6 minutes. No configuration or schema change.

- PostgreSQL's time limits now hold behind PgBouncer too: KyNotes sets them on each connection right after opening it, no longer in the connection's start, which PgBouncer drops. They are 5 seconds for a lock and 30 for an idle transaction, as before, and new for a serving replica 60 seconds for one statement; `lock_timeout`, `idle_in_transaction_session_timeout` and `statement_timeout` in `KYNOTES_DB_DSN` still win. A connection that doesn't keep them is closed, so a start fails with a message that names session pooling instead of running without limits. Migrations, backups, restores and commands have no statement limit, and a start waits for another replica's migration as long as it takes. Single-tenant installs change nothing.

- When somebody's first sign-in happens twice at the same moment, in two tabs or on two devices, both now get the same new account; one of them used to end with an error.

- A browser's push subscription moves to another account only when the browser shows the subscription's own keys (`keys` in `PUT /api/v1/push/web/subscriptions`, as `PushSubscription.toJSON()` gives them); otherwise the answer is 409 `subscription_in_use`, and the page makes a new subscription by itself. KyNotes keeps a hash of the keys, not the keys. Migration 0047 adds that column to `web_push_subscriptions`.

- **Create team notebook** inside a team now asks first and names everybody who gets the new notebook's key, by user ID and name; "No" creates nothing. **Approve and share keys** gives keys to the person approved; if others wait as well, the page names them and asks separately. If somebody joins the team in between, the notebook is not created and the question comes again with the new names; if somebody has to upgrade their encryption first, the page says who. After an approval the page also names every notebook of the team the person still can't read, and what to do. A "No" to somebody's fingerprint ends the questions for that approval. A new notebook that got its key but not its name stays in the list with a note to rename it; the clean-up after a failed creation (`DELETE /api/v1/containers/{id}/blank`, new) deletes only a notebook nobody has used, otherwise 409 `not_blank`. With password sign-in, where an owner's browser shares keys by itself, an approval works as before. An edit that waits for a notebook's key no longer repeats the whole key check every 15 seconds under single sign-on. No configuration or schema change.

- Multi-tenant: `GET /readyz` adds `"tenancy_sync":"failing"` once no replica has finished reading KyIdentity's organizations for five minutes; a server that just started waits five minutes before it says so. The field also appears when the database hasn't answered this question for five minutes. After a restore from a backup the field also appears while KyNotes is still reading everything from KyIdentity again, if that takes longer than those five minutes; customers are refused until it is done. The answer stays 200: without a restore, everybody can still work until 24 hours have passed, so there is time to repair it. Watch for this field. Single-tenant installs never show it. No configuration or schema change.

- The share links of a person KyIdentity deletes stop working with that message, since nobody could revoke them any more. Whoever only had the link gets "not found"; the page itself stays in its notebook. The links of somebody who is disabled still work until they expire (7 days when made in KyNotes, 30 at most). No configuration or schema change.

- Multi-tenant: when KyIdentity erases a person for good, a message about them that arrives later no longer changes their account here, so the erasure always runs to its end. An erasure that an earlier version left unfinished is finished within minutes of the update; nothing has to be done. Somebody erased before they first opened KyNotes is refused at once, no longer only after the next read of KyIdentity's list. No configuration or schema change.

- Somebody who was disabled in KyIdentity before they first opened KyNotes now gets 403 `account_disabled` at sign-in instead of 500. In multi-tenant mode they can also sign in once they are enabled again; until now the message that enabled them was ignored, because they had no account here. If this has already happened to somebody, run **Resync** on the KyNotes connector in KyIdentity after the update. No configuration or schema change.

- When KyIdentity deletes a person, KyNotes now frees their username at once, so somebody who comes back with a new account can sign in under the old name; until now that was refused. The new account starts empty. The deleted person's pages, comments and place in shared notebooks stay as they were and are shown as "Former member". Disabling somebody, or turning KyNotes off for them, keeps their name and data as before. Usernames that begin with `removed:` are reserved for such accounts. No configuration or schema change.

- Multi-tenant: every member can now start a shared notebook. **New team notebook**, below **New notebook**, asks for its name and then for the first person's user ID (their Settings shows it), and gives the link to send them. Closing the page in between loses nothing: the notebook says that nobody was added yet and offers **Add person**. An ID that nobody in the organization has is refused in plain words. When a removal retires a notebook's key, its owner is now told to set up a new one, no longer to ask another owner. Once an invited person has joined, the owner's open page says who can't read the notebook yet, by user ID and name, and offers **Share keys** there, also when another notebook is open. Only the people named beside the button get the keys, the questions about encryption keys name the notebook, and opening another notebook meanwhile ends the step; the new member's page names whom they wait for and opens the notebook by itself once the keys are shared, or says that the notebook is gone. The same step is offered to whoever becomes the owner after somebody left for good. In single-tenant installs an administrator still creates team notebooks. No API route, configuration or schema change.

- Directory updates from KyIdentity (`/api/v1/sync/events`, `/api/v1/sync/readback`) are now answered 503 `unavailable` with `Retry-After`, within 4 seconds, when the database fails or is busy; it used to be 500. Nothing of the update is stored then, and KyIdentity sends it again by itself. 500 `sync_failed` is left for a commit whose result is unknown; sending the update again is safe there too. Removing someone no longer fails when the username in the update belongs to another account here, or is one KyNotes can't store. Adding or renaming someone whose new username belongs to a local administrator answers 422 `username_conflict`, so KyIdentity shows it at once instead of repeating it; while the name belongs to another person it is 503 with the same code. No configuration or schema change.

- KyNotes now accepts KyIdentity's message that a person's second factor was reset (`user.mfa_reset` on `/api/v1/sync/events`); it used to answer 400, after which KyIdentity sent nothing more about that person. The message itself changes neither the account nor its sign-ins: KyIdentity ends those with its normal logouts. No configuration or schema change.

- Multi-tenant: the staff organization is no longer turned off by the organization list from KyIdentity when the server's first cell isn't called `local`; only its status stops it. One that was turned off serves again after the next start. No configuration or schema change.

- Multi-tenant: nobody signs in with a password any more, staff administrators included. Sign-in, password change, confirmation by password and recovery by code answer 404, sessions that began with a password end with the update, and the `user` command and a start with `BOOTSTRAP_ADMIN_PASS` are refused. A staff administrator's account is now created at their first sign-in with KyIdentity: use a separate KyIdentity account of the staff organization with the `kynotes.admin` role. When such a sign-in is refused, the sign-in page says why. Backup capsules, deposits, pairing and drills are off there too, routes and commands: the server is backed up with its database. These routes, like first-run setup and the sign-in settings, now answer 404 to everybody before the size, the rate or a sign-in is checked. No account is deleted. Before updating, remove `BOOTSTRAP_ADMIN_PASS` from the environment. Single-tenant installs change nothing.

- Changing the server's default theme (`PATCH /api/v1/admin/settings`) now asks the administrator for a fresh confirmation, as every other administrative change does, in single-tenant installs too. No page in KyNotes sends this request; a script that does has to confirm first.

- Multi-tenant: saving goes on while KyIdentity can't be reached. The storage limit it last named for an organization counts for 24 hours after the report it answered, instead of 15 minutes. When there is no limit to go by (none was named yet, the next answer is on its way, or none came for a day), a write that needs more room is answered 503 `unavailable` with `Retry-After`; it used to be 413 `quota_exceeded`, "There is not enough storage left", after which the browser stopped sending. Edits, and attachments whose upload has begun, stay in the browser and go up by themselves later. A write over the limit still gets 413, and a lower limit counts at once. After an organization is paused and active again, a write waits for its new limit instead of hearing that storage is full. Migration 0046 adds four columns to `org_pool`. Single-tenant installs change nothing.

- A browser now remembers a notebook's key generation only from a key it has accepted, not from what the server reports. One wrong number can no longer close a notebook for good. Once the server has named a newer generation, a browser writes nothing more with its older key; the next key, which an owner's or administrator's browser makes by itself, opens the notebook for writing again. Each request that carries a notebook's key, or something sealed with it, is checked again right before it is sent. An envelope of an older encryption kind is accepted only for generations before the newest accepted key.

- With Notes open in two tabs, a file one tab finished uploading, or started again, no longer stays listed as uploading or waiting in the other until a reload. When the server ends an upload because a chunk doesn't fit it, it removes the received part only after it has recorded that; while the database can't answer, it answers 503 and the upload can go on. No API route, configuration or schema change.

- Hosted Android sign-in: the app's own sign-in now reads and writes what its person's browser does: notebooks, sections, pages, conflicts, comments and attachments, with the same roles, quotas and rate limits. It can make the first key of a new notebook that only its person is in. Members, invitations, teams, later keys, sharing, devices and account changes stay in the browser, and a fixed list of routes refuses everything else. Every write checks the device, the account and the organization again in the transaction that stores it, and its audit record names the device. A device paired by QR code still reads only the notebooks selected for it.

- New `POST /api/v1/devices/self/revoke`: a phone, also one paired by QR code, ends its own sign-in with its own credential and nothing else. It works while the organization or the person is paused. The person's notebooks, their other devices and their browsers stay as they are, and the last copy of a notebook key is kept, as when a device is removed in the browser. No configuration or schema change.

- Every change to a notebook's content now checks the person's membership and role in the same transaction that stores it, for the browser too: pages and their deletion, conflicts, comments, uploads and a page's attachments. Someone removed or given a lower role in between changes nothing, and neither does anyone in a notebook whose team was deleted.

- A deleted page's or notebook's attachments and previews answer 404 at once, not only after the clean-up. Deleting a page, or removing its attachment, in a notebook that is already deleted also answers 404.

- An attachment whose upload the server has ended, for example after a day, is uploaded again from the encrypted copy the browser kept; it used to say "waiting to resume" for ever. One the server refuses for good (no storage left, too large, the notebook deleted or no longer yours to edit) now says why and waits for Retry, instead of being sent again every 15 seconds. A cancelled upload no longer comes back after a reload.

- Cancelling an upload waits for a chunk that is being stored, and a chunk or a finalize whose upload has ended meanwhile answers 410 and stores nothing; before, a chunk could be confirmed whose file was gone. A finalize sent twice at once answers the same twice, and a cancel, or a full quota, that arrives after an upload has finished changes nothing about it. While the database can't answer, an upload answers 503 instead of 404. No API route, configuration or schema change.

- Task reminders sent to a browser now follow the sign-in that turned them on. Signing out, signing out everywhere, a sign-out from KyIdentity, a password change or an encryption key reset in another browser, an administrator's password reset, account recovery, disabling or removing the account, and deleting its organisation end them for that browser, also when its session had already run out; enabling the account again doesn't bring them back. A session that only runs out doesn't end them, but they stop 30 days after the last sign-in. Opening KyNotes while signed in renews them without asking. While an organisation is suspended or a person is paused, nothing is sent and the registration is kept. A browser registered before this update gets no reminders until KyNotes is next opened there while signed in, because its registration names no sign-in, so a sign-out from KyIdentity could not find it. Adds columns to one table (migration 0045, SQLite and PostgreSQL); no configuration change. **No rolling update to this release:** stop every old KyNotes server, the one that runs the reminders included, before the first new one starts. An old one that keeps running can still send a push, an empty one, to a browser that has signed out.

- A sign-out KyIdentity sends because an organisation isn't active (`ky_reason: org_not_active`) now also looks at the person. If the organisation or the person is off in KyNotes, the sign-in is kept for the return, as before. If both still look active here, because the person's own update is late, the sign-in ends as expired: the browser asks for a new sign-in, and a phone does too and keeps its copy. No configuration or schema change.

- While an organization is suspended, opening Notes in a browser that is still signed in now says that the organization isn’t active and to ask its administrator. It said that the server can’t be reached. Try again still continues where you were once the organization is active again. UI only; no API, schema or configuration change.

- A phone paired by QR code is now told `device_revoked`, and erases its copy, when its account is disabled or removed, as the Android app's own sign-in already was; before, it got a plain 401 and kept it. One that was only unpaired still gets the plain 401. A phone that was offline while its account was disabled and enabled again keeps its copy: the Android app's sign-in then ends as expired (`session_expired`) and the app asks for a new one, also after a role change; phones already signed out by a disabling before this update can't be told apart and still erase. An account status the server doesn't know never makes a phone erase. Self-hosted and multi-tenant. No configuration or schema change.

- Multi-tenant: a phone learns later that its account was erased, also when its whole organisation was deleted, and also a phone paired by QR code. It is told `device_revoked` from the start of the final deletion on, for 100 days, and never while a deletion is only scheduled; a deletion KyIdentity has reported as final stays final. After a restore from a backup or a change of the identity provider, the Android app's sign-in ends as expired (`session_expired`): the app keeps its copy and asks for a new sign-in. **No rolling update to this release:** stop every old KyNotes server, the one that runs the reminders included, before the first new one starts. An old one tells phones to erase as soon as an organisation is marked deleted, before the final deletion begins. No configuration or schema change.

- Multi-tenant: a phone that connects only after its account was completely deleted ("Delete everything") is now told so (`device_revoked`) and erases its copy; before, it got a plain 401 once the server had removed its record. For 100 days the server keeps the hash of the phone's random secret and the day of the deletion, and nothing that names a device, a person or an organisation. One removed before this update still gets the plain 401 and keeps its copy. Adds one small table (migration 0044, SQLite and PostgreSQL); no configuration change.

- A database that can't answer is no longer taken for a limit reached or a wrong password. While PostgreSQL restarts, sign-in, recovery, step-up, password changes, the Krotri app sign-in and the back-channel logout used to answer 429 or 401, and a paired device could get 401. They now answer 503 `unavailable` with `Retry-After`, are logged, and the attempt isn't counted. An app sign-in whose one-use code is already spent still gets `restart_sign_in`.
- Opening the address of a page in the very moment its notebook finished loading now opens that page too. The app could write the notebook's address over the new one before the browser had reported the change, and the page stayed closed, also after a reload.

- The button that sets up a notebook's keys said "confirm with undefined" for people who sign in with single sign-on, and the browser tab was titled "undefined" while Notes was open. Both now show the product's name, in the Ky and the Krotri build. UI only; no API, schema or configuration change.

- Opening the address of a page while its notebook was still loading (a link, a bookmark, or the Back button right after signing in) now opens that page. The app ignored the change and then replaced the address with the notebook's, so the page stayed closed, also after a reload.

- Multi-tenant: the clean-up of stored files that nothing uses any more, and the removal of a deleted organisation's data, now need a complete read of the organisation directory from KyIdentity within the last hour, checked again before each deletion. A removal that has begun stops when the deletion is taken back or the answer gets too old, and goes on after the next one. During an outage KyNotes keeps serving on the last answer for 24 hours, and until now this clean-up ran as long, so an organisation suspended meanwhile could lose files for good before KyNotes heard of it; the removal didn't look at the answer's age at all. What is due is deleted once KyIdentity answers again, and after the update to this version nothing is until its first answer. Serving and single-tenant servers are unchanged. No schema or configuration change.

- A suspended organisation, or one that loses this app, no longer ends its people's sign-ins. Sessions and devices are refused with 403 `org_not_active` while it isn't active and work again when it is, without a new sign-in or linking a phone again; before, sessions were deleted and phones got 401. Reminders wait. A deleted organisation still ends every sign-in, and a disabled or removed person still loses theirs. KyNotes now understands KyIdentity's `ky_reason`: `org_not_active` in a logout or in an inactive directory update pauses instead of revoking, and `sign_in_again` in a logout ends sign-ins as expired. Without it, or with a value KyNotes doesn't know, nothing changes. A database error on a device's request is now 503 with `Retry-After` instead of 500, and a request with device headers is answered for the device alone, never for a cookie sent with it. When an organisation stops, the audit log has `org.stopped`; `org.sessions_ended` now appears only for a deleted one. While someone is paused, an administrator can't change their role or status or reset their password (409 `account_paused`), and their own recovery code waits. Update every KyNotes replica before KyIdentity starts to send `ky_reason`, and go back to an older version only while nobody is paused: it takes a paused person for a disabled one. No configuration or schema change. See docs/SSO.md.

- Deselecting a notebook on a paired device no longer deletes the last copy of its key. `PUT /api/v1/devices/{id}/containers` still deletes the device's keys for the notebooks it no longer lists, except one that is the only copy left that someone could open (per notebook and key generation), as removing a device already did. A copy counts for that only on a device that is still signed in and has the notebook selected, of an active account that is a current, approved member of the notebook. A copy for someone's identity counts only while the identity's private key can still be recovered, with the account's password, a recovery code or Krotri sign-in; a password reset or account recovery takes the password's copy of it away first. Before, removing a device also counted the copy of a disabled account, a former member, an expired sign-in or a device without the notebook selected, and could so delete the last usable one. The same rule now holds for an administrator password reset, account recovery and an identity reset. It answers 204 as before; `X-Kynotes-Kept-Keys` gives the number of unlisted notebooks whose key this device keeps a last copy of, also those without content yet. The device can't fetch a kept key until its owner selects the notebook again. Two devices that deselect a notebook at the same moment never both delete their copy. No schema or configuration change.

- Less background database load with many organizations: the storage report to KyIdentity now runs a fixed number of statements for each batch of up to 250 organizations instead of several for each one. About 18 statements report 500 organizations where about 5,500 did, and a pass that only reschedules them costs 8 instead of about 2,500. Each batch is one short transaction (about 12 ms to prepare and 26 ms to install 250 organizations in local tests) with the same checks, flight reservation, sequence and grant rules as before. A batch never waits for an organization another request is writing: it takes the free ones at once, then tries each busy one alone for at most 250 ms, soonest-expiring grant first, within 2 s a round. Each of these transactions ends at one deadline, its locks, statements and commit included: 1 s for a batch, the 250 ms wait for one organization. On PostgreSQL 17 or later the server ends one by itself half a second later, a slow commit included. One still busy is left out and logged: `org_busy` is tried again a second later; `grant_busy` (an answer that gives headroom arrived but could not be stored) reports again after a minute with a new sequence number, its growth capped until then. An answer that takes headroom away (no grant, or a lower ceiling) is never dropped, and it counts at once: the stored ceiling is lowered without waiting for the busy write, so the next growth past it is refused, also after a restart. The rest of the answer is logged `revocation_busy` and stored at the start of every following round until it is in. A report whose answer was never stored is now marked so in the database and sent again, at once after a restart. Expired upload sessions and spent share links, which change an organization's charge, are now deleted per organization under its writer lock, in batches of 500; one another request is writing is left for the next pass. An organization whose charge would pass the largest 64-bit integer is left out of its report alone. One organization whose usage cannot be reported no longer stops the others: it is left out and logged by its opaque ID (`org_id`, now an allowed log field), and if a later batch fails, the reports already prepared are still sent instead of waiting a minute. Schema: migration 0043 adds one column, `org_pool.answered_seq`. No wire or configuration change.

- Multi-tenant: KyNotes no longer keeps serving on an old copy of the organisation directory, and no longer signs people out when it can't refresh it. Each server now records, on the database clock and shared by every replica, when it last read the whole directory from KyIdentity; a failed or partial read doesn't count. If that is more than 24 hours ago, or more than 5 minutes in the future (a database clock that was wrong), or while a restore is being replayed, an organisation last reported as active gets 503 `unavailable` with `Retry-After` on its sessions, devices and share links. They are kept, with every key, and work again after the next complete read. A page read, save or upload that is under way when that happens gets the same 503, changes nothing and can be sent again. A new upload that can't be started, for that or any other reason, no longer leaves its declared size counted against the quota until it expires. An organisation last reported as stopped is still refused as before, also during a restore. One that the restore has not checked yet waits with a 503 too. Sign-in for such an organisation, and a sign-in on a fresh server whose first directory read fails, answers 503 instead of `org_not_active`; the Android sign-in is asked to start again. The staff organisation and single-tenant installs are unchanged. The first start after this update counts as a read an hour ago, so nobody is locked out before the first poll. No schema or configuration change.

- A database outage no longer signs people out. A session lookup that failed in the database used to answer 401 "unauthenticated", the same as a real sign-out, so the web app forgot its cached app key and showed "You were signed out" on queued edits. Only a missing, malformed, revoked or expired session, or a disabled account, now gets 401; any other lookup error answers 503 `unavailable` with `Retry-After` and never runs the route. This covers every session check, `GET /api/v1/auth/session`, administrator role checks and admin intake. Queued edits stay queued and retry, and the key is kept. A Single Sign-On step-up callback that hits the outage asks for a fresh sign-in instead of reporting the session as changed. Logout and "sign out everywhere" whose revocation does not commit now answer 503 "not signed out yet" (it was 500) and still leave the cookies in place, so trying again really ends the session. Logout also refuses a request that carries a device credential along with the cookie (400, nothing signed out), since it would end only the cookie session; no client sends both. No schema or configuration change.

- Signing out while the server can't be reached no longer pretends to succeed, and the start-up check no longer shows the sign-in page when it got no answer. If the session check fails for any reason other than being signed out, the app says it can't reach the server and offers Try again. Sign-out now closes the key and the notes in every open tab at once, then ends the server session; if that fails, each tab (even after a reload) shows "Not signed out yet." with Try again until the server confirms. If changes are still waiting to be saved, sign-out first says how many and that they stay encrypted in this browser until the next sign-in here; nothing waiting is deleted. If the browser's storage doesn't answer within 3 seconds, sign-out says that some changes may not have been saved, and goes on. A lost CSRF cookie no longer blocks sign-out: the app reads the session once to get a new one and tries again. A 401 on sign-out counts only once a session read also answers 401. "Forget this device" deletes this browser's copy of the key first and signs out only once that worked (waiting at most 3 seconds; a blocked browser store counts as a failure). If it fails, nothing is signed out and the page says "This browser’s copy of your key could not be removed." with Try again and Sign out anyway; after Sign out anyway, and when the signed-out page cannot wipe a hosted app key either, the signed-out page keeps saying the key is still in this browser, with Try again.
- A page now names the session it belongs to. `GET /api/v1/auth/session`, sign-in and setup answer a `sessionMark` (a SHA-256 of the stored session ID with a fixed prefix, truncated to 32 hex characters; the same for the session's whole life, another for every sign-in), and the web app sends it as `X-Kynotes-Session` on every write and on sign-out. A cookie-session write whose header names another session gets `409 session_changed` before any handler runs and changes nothing, so a tab left open after another tab signed in, or signed out and back in, can't write or sign out under the new sign-in; its waiting edits stay queued. A request without the header is checked as before. A waiting sign-out a reload must finish is now a cookie per sign-out, named by that mark: `__Host-kynotes_sign_out_<mark>` on https (so no neighbouring subdomain can set one that passes for it) and `kynotes_sign_out_<mark>` on plain http (`SameSite=Strict`, `Path=/`, `Secure` on https, no longer than the session lives). A sign-out whose page had no mark (an older server during a rolling update) is kept too, under one fixed name. It can't tell which session it was for, so it ends none by itself: the notes stay closed until the server answers that nobody is signed in, someone signs in, or the person presses Try again, which signs out the session this browser holds. Such a page also reads its session just before it signs out: another account's is left alone and opened, and one of the same account that may be a later sign-in stays until Try again. A session one of them names finishes signing out, another sign-in opens and they go, and an answer that can't tell keeps the notes closed with Try again, never guessing by the account. Each sign-out sets and drops only its own cookie, so tabs signing out different sessions never overwrite each other, and one that answers late never drops a later one's. A confirmed sign-out waits for the key wipe (at most 3 seconds), then loads a fresh page (`?signedOut`) that checks the session before it says "You signed out", so nothing of the old account stays in memory and a sign-in made meanwhile in another tab is opened, never covered. That address carries no instruction: opening it while signed in keeps the cached key and the session, and a key wipe the sign-out left running is finished only by the fresh page's 401, never over a sign-in found there. A sign-out that finds another sign-in shows that account. A slow push-subscription clean-up holds a sign-out for at most 3 seconds. After a sign-out, the tab reloads as the account signed in when another tab signs in or when it comes back into view. A page whose start-up check got no mark (an older server during a rolling update) reads its session again before every write, when it comes back into view and every minute. Once that is another account's, or has a mark, the page writes nothing more and reloads as the session it finds. A write still waiting for that read when the page signs out is not sent. The mark is never logged or audited. No schema or configuration change.
- Disabling an account no longer deletes its notebook keys. It still signs out the account's sessions and paired devices, and a revoked device can fetch nothing, but the server keeps the keys wrapped to those devices, so enabling the account again loses no notebook. No other change of access deletes the last copy of a notebook key either: removing a device, an administrator password reset, account recovery and an identity reset still delete the revoked devices' keys, except one that is the only copy left that a live device could open (per notebook and key generation). Removing a device that held such a copy still signs it out and answers 204 as before; the `X-Kynotes-Kept-Keys` header gives the number of notebooks with some content that can only be opened with the kept key, and the audit entry records it (`keys_kept=N`). Removals of an account's devices run one after the other, so two devices removed at the same moment never both delete their copy. Current apps wrap every new notebook to the account's identity as well, so this protects accounts that only ever used a paired device. No schema or configuration change.

- Changing an account's role now ends its sessions. Editing an administrator account in the admin console ended its sessions only when the account was disabled, so a session that was open when its administrator access was withdrawn got that access back the moment it was granted again. Granting or withdrawing administrator access now ends the account's sessions and paired devices in the same transaction as the change, as directory and setup grants already did, and for a single sign-on account it also invalidates earlier sign-in proofs. If ending them fails, the role is not changed. An edit that keeps the role, such as a quota change, keeps the sessions; disabling still ends them, as before. Disabling a single sign-on account now also invalidates its earlier sign-in proofs, so a sign-in that was under way when the account was disabled can't open a session after it is enabled again, even with the same role. That is decided by when this server began the sign-in, on its own clock, so an identity provider whose clock runs ahead can't carry an earlier sign-in past the cutoff; a sign-in begun after it works at once (from the next second). The edit's audit entry is now written in the same transaction as the edit: if it can't be written, nothing changes and the console gets a generic error. An administrator still cannot change their own role. A role change deletes no keys, so nobody loses access to notes. No schema or configuration change.

- Fewer "service busy" refusals for short bursts: when many reads reach a replica in the same instant (a stalled network that then sends everything at once), the replica-wide queue held four requests per database slot for 650 ms and refused the rest. It now holds ten per slot (at least 16, at most 256) for up to 1 s, so about 75 cheap reads at once on 7 slots are all answered. A flood still gets 503 with `Retry-After` once the queue is full or the wait runs out, as before, and each waiting request may hold its place for up to 1 s instead of 0.65 s. Body intake and blob transfers wait up to 1 s too. No database connections are added and no configuration changes.

- Opening a finished Single Sign-On callback again (the Back button, a bookmark or a restored tab) no longer shows raw JSON. A browser that is still signed in goes to the app; otherwise it sees the "couldn't complete sign-in" screen with a button to start again. This now holds however the sign-in started. API callers still get 400 `invalid_state`; no second session is created and the existing one is untouched.

- The hosted (Krotri) build shows the "Code not verified" notice under the legal footer on every page, as the other hosted apps do, not only where keys are handled: sign-in, shared notes and the app frame of every install. The self-hosted build is unchanged. UI only; no API, schema or configuration change.

- Fewer "service busy" refusals on small database budgets: with `KYNOTES_DB_MAX_OPEN_CONNS=5` (two request slots) a replica queued at most two requests, so a brief slowdown answered 503 at once while PostgreSQL had room (seen at 300 active users in UAT). The wait queue now holds at least 16 requests across the replica and 8 per account, each waiting at most 650 ms as before; a flood past the queue is still refused immediately, and the per-account cap on running requests is unchanged. Replicas with four or more slots keep their queue sizes. `docs/DEPLOYMENT.md` now states the queue sizes and the 650 ms wait (it still said 250 ms and one waiter per slot).

- Capacity for shared office addresses: Single Sign-On no longer shares the 10-a-minute password-login bucket. Starting SSO (`/auth/oidc/login` and its aliases), the email routing step (`sign-in-route`) and the Android sign-in start use a new per-address bucket, `ratelimit.sso_start_per_minute` (`KYNOTES_RATELIMIT_SSO_START_PER_MINUTE`, default 300 a minute, IPv6 grouped by /64), so 200 people behind one NAT address can each sign in within a minute; office networks keep their extra shared budget. Those steps only redirect to the identity provider, which checks and throttles the credentials. Password login, login parameters, recovery and step-up keep `ratelimit.login_per_minute`, and so do the steps that bind or register something: the keyring-binding claim is limited per account, and the Android exchange, which registers a device, stays at 20 a minute per address and gains a per-account limit at `login_per_minute`. Pending sign-ins are now bounded per replica in memory, never by evicting one in flight: one address may hold at most twice the SSO rate (600) and is then refused with 429, and a replica refuses new starts with 503 and `Retry-After` at 20,000 (the old shared cap of 1,024 evicted the oldest, so one busy address could push out everyone's sign-ins). The per-address count uses a keyed hash of the address that rotates every 24 hours and is never stored; the shared pending-sign-in table stores no address and no longer runs a count on every start. `ky-primitives` moves to v0.14.0 for `iphash`. At the default the replica configuration fingerprint is unchanged.

- ky-ui 0.21.1 (`18235c80`): adds shared `account.js` (`accountName`, `storageMeter`, `formatBytes`) and `.ky-storage` styles, puts each sentence of the update notice on its own line (`update.js` + `shell.css`), updates `keyring.js` with lone-surrogate rejection and optional memory-only handoffs (`persistKek: false`), drops the redundant local legal-footer CSS shim, and rebuilds both `internal/web/dist` and `internal/web/hosted/dist`.
- Hosted native Android sign-in (server side of the keyring standard for the Android app): `POST /api/v1/auth/native/oidc/{start,exchange}` signs the app in through a verified App Link and registers a paired device that lasts 30 days idle (90 days at most) instead of the 24-hour cookie session, so the app can keep a keyring-wrapped identity. The same device credential claims the one-time keyring binding and makes the insert-only first identity write; a logout at the Krotri Account revokes it, and the app is told `device_revoked` or `session_expired` apart. Pending sign-ins are bounded per network block, `GET /.well-known/assetlinks.json` is served from `KY_ANDROID_ASSETLINKS_JSON`, and migration 0039 adds the device columns and three small tables (SQLite and PostgreSQL). Self-hosted installs are unchanged: every native route answers 404 there.
- Hosted reload fix: with the Notes key cached, a reload no longer shows "Your encryption key is not available right now". The encryption module now loads before the cached identity opens. The web app also gets the key-page protections the keyring spec requires: the page is one script with a SHA-384 `integrity` attribute, the page is served with `Integrity-Policy: blocked-destinations=(script)`, and a hosted member sees "Code not verified: you're trusting Krotri's server for this page." (Ky and Krotri builds share the build; the notice shows only for hosted sign-in.) The bundle no longer code-splits, so the first load is larger.
- Hosted (multi-tenant) sign-in now takes the account's encryption key from the Krotri Account keyring: the browser starts sign-in by POST with a one-time X-Wing `keyring_pk`, and KyIdentity returns Notes' own subkey in the URL fragment. A first open makes the post-quantum identity silently and stores it as a `keyring/1` copy under that subkey, so a hosted member sees no encryption-key banner and no recovery code, and the Emergency Kit restores Notes on any browser. The server never sees the subkey; an administrator, a member signed out of KyIdentity's keyring or a browser that continues without the key stays locked. Migration 0038 adds two small tables (SQLite and PostgreSQL). Self-hosted installs are unchanged.
- ky-ui 0.19.1: the Krotri operator line now reads "Krotri, built on Ky Technologies." (Krotri is a registered D/B/A), replacing "Krotri is operated by busnes.app LLC. Built on Ky Technologies." The Ky line, the `operator` field and the legal pages are unchanged.
- ky-ui 0.19.0: the brand profiles' slug is now `ky` / `krotri` (was `zentri`); no visible change. The browser legal check now also pins each build's name, brand line and default theme (Busnes for Ky, Heather for Krotri) to ky-launch#11, and CI keeps both builds' legal screenshots as the `brand-gallery` artifact.
- The private hosted build (`-tags kyhosted`) now accepts only the Krotri identity provider,
  `https://id.krotri.app` and the qualification cell `https://id.staging.krotri.app`, matching
  KyIdentity. The old Zentri issuers are refused. Public and end-to-end test builds are unchanged.

- ky-ui 0.18.0 (`4dee897`): sign-in, setup, shared notes and the app shell end with the build's operator line. Hosted Krotri adds EULA and Privacy Policy links above it and keeps the legal names together; public Ky has no Krotri legal links. Enlarged text wraps without clipping. No account, storage or configuration migration is required.

- The private hosted build (`-tags kyhosted`) now serves **Krotri Notes**. `npm run build` also
  writes the `KY_BRAND=krotri` build, committed as `internal/web/hosted/dist`, and only a
  `kyhosted` binary embeds it. Public and self-hosted binaries and images still serve KyNotes.

- Multi-tenant mode: organisation storage grants no longer expire while storage cleanup runs, so saves no longer fail with 413 `quota_exceeded` for an hour-long window. Cleanup now runs in short slices that resume where they stopped, and it no longer pauses every organisation's writes when it starts. Self-hosted installs are unaffected.

- ky-ui 0.17.0: the public build shows as **KyNotes** (page title, install name, push title, Account shown as KyIdentity); only `KY_BRAND=krotri` at build (the hosted service) shows Krotri Notes. Appearance offers Busnes, Matter, Keystone, Forest, Damson and Nord; Keystone replaces Ocean and Damson replaces the Ky pair, and a saved Ocean or Ky choice moves to its replacement once. The hosted build offers Heather in place of Busnes and starts on it. Self-hosted installs need no change.

- Hosted sign-in reuses the identity provider's validated redirect endpoint for up to one minute per replica. The callback still checks current provider metadata; self-hosted sign-in is unchanged.

- The hosted build (`KY_BRAND=krotri`, see the ky-ui 0.17.0 entry above) shows as **Krotri Notes** (ky-ui 0.15.0 brand config): the page title, install name ("Notes" under the phone icon), sidebar, sign-in, About, reminders, push notifications and the web copy. Single sign-on is named Krotri Account in place of KySignOn and KyIdentity. About's "Developed by Busnes.app" becomes the brand line "Built on Ky Technologies.". A downloaded backup is now named `Krotri Notes.kycap` (same format) and a saved recovery code file starts "Krotri Notes recovery code". The page title and install names are set at build from ky-ui's generated `brand-build.json`. Server error text, env vars, the image, storage keys and the backup capsule identity stay KyNotes. CI runs ky-ui's `check-brand.mjs` on `web/`.

- Self-hosted browser sign-in reads email domains from KyIdentity and keeps the password form and single sign-on button when the list is empty or unavailable. Existing installs need no new setting. `KYNOTES_SSO_EMAIL_DOMAINS` remains an explicit override. Hosted browsers still go straight to Krotri Account.

- Multi-tenant mode: saves no longer fail with 413 `quota_exceeded` while an organisation's storage grant renews. Self-hosted installs are unaffected.

- `KY_CELLS` is refused at startup in single-tenant mode, like the other multi-tenant settings. It lists the cells a multi-tenant deployment serves. Self-hosted installs need no change.

- `ky-primitives` moves to the revision whose `suitedir` lists organisations (`90b0e58`), for the multi-tenant mode's org mirror. No other package KyNotes uses changed; self-hosted installs need no change.

- `KYNOTES_SSO_ISSUER`, `KYNOTES_SSO_CLIENT_ID`, `KYNOTES_SSO_CLIENT_SECRET` and `KYNOTES_SSO_HMAC_SECRET` are refused at startup: they belong to the multi-tenant mode. Self-hosted installs keep configuring single sign-on in the administrator console.

- `KYNOTES_DB_DSN` is refused at startup: a PostgreSQL database serves only the multi-tenant mode, which this release does not run. Self-hosted installs keep SQLite and need no change. The release adds the PostgreSQL driver `github.com/jackc/pgx/v5` (v5.13.0, the version the other Ky servers ship) for that mode.

- Groundwork for a multi-tenant hosted mode, with no change to self-hosted behaviour. Starting this release migrates the database (migration 0032): every account, notebook, page version, attachment, upload and share link is recorded in the install's one organisation, and existing audit history is kept. `KYNOTES_TENANCY` may be left unset or set to `single`; `multi` is refused at startup because that mode is not complete, and `KYNOTES_STAFF_ORG_ID` and `KYNOTES_REGION` are refused because they apply only to it. Once migrated, the database cannot be opened by an older release: keep a `copy-data-dir` copy from before the upgrade if you may need to go back.

- Keep SQLite `v1.62.0` with its upstream-required libc `v1.80.1` and memory `v1.12.1`; defer independent updates of those runtime dependencies.

- Prepare application version `0.6.1` (from `0.6.0`) for the compatible dependency refresh. Rebuild or install the updated application; this version bump requires no additional data, account, key or configuration migration.

- Adopt the published `ky-primitives/offsite v0.3.0` release. Rebuild the application and verify configured S3, SFTP and SMB destinations; no stored-data or credential format migration is required. The release retains strong SFTP key/algorithm requirements and idle/total transfer budgets. See the [module release notes](https://github.com/Busnes-app/ky-primitives/blob/offsite/v0.3.0/CHANGELOG.md#offsite-module) for compatibility checks.

- Refresh compatible dependency versions and lockfiles. Rebuild or install the updated application; no database, configuration, account or key migration is required.

- Office networks can skip the per-address sign-in limit. Staff behind one NAT address share the login, login-parameter, OIDC sign-in and recovery buckets (`ratelimit.login_per_minute`) and can trip them together. An administrator lists the office's networks under **Server → Office networks**, or the operator sets `ratelimit.exempt_networks` (`KYNOTES_RATELIMIT_EXEMPT_NETWORKS`); the two lists are combined. Requests from a listed network skip those per-address buckets only: the per-account lockouts and every per-account bucket still apply. All listed networks together share one budget of 300 requests a minute per bucket; past it, their requests meet the per-address bucket again, so one host inside the office cannot make unlimited attempts. Login and recovery now reserve their lockout attempt before checking the secret, so concurrent wrong guesses at one account cannot get past the three-failure lockout. The list is empty by default; ranges broader than /16 (IPv4) or /48 (IPv6), loopback and invalid entries are refused, at startup for the configuration and with 400 for the setting. The match uses the client address resolved through `server.trusted_proxies`, so a forged `X-Forwarded-For` cannot claim a listed network. Saving needs a password step-up and is audited as `admin.rate_limit_networks`; the screen counts the requests that skipped the limit. New admin routes GET and PUT `/api/v1/admin/rate-limit-networks`. List only networks you control: never guest Wi-Fi, a VPN exit or the reverse proxy (docs/DEPLOYMENT.md "Office networks"). `ky-primitives` moves to the revision that adds its `netallow` package.
- Stopping the server no longer waits up to 17 minutes for a backup. On stop, a backup, pairing claim or `apply-setup` in flight is interrupted: the snapshot and the upload are cancelled, the interruption is audited as `backup_stopping`, and the scheduled backup runs again about a minute after the next start. `docker-compose.yml` lowers `stop_grace_period` from 17m to 2m; a Kubernetes `terminationGracePeriodSeconds` of 120 is enough.
- A Settings tab chosen from the gear menu while the first notebook was still loading no longer drops back to the notebook.
- New comments and share links preserve backup capacity: writes that exceed the server-wide database budget return 507 `storage_full`. Backups explains the 90% admission ceiling.
- Comment authors and notebook owners/admins can delete comments from their row menu. Deletion is audited, releases quota and removes mentions; removing a member retains their comments.
- Unsent drafts survive reload, including edits typed after a conflict; recovery preserves another tab's newer copy. Retrying a sealed edit after a lost save response acknowledges its original version without a duplicate conflict.

## 0.6.0 — 2026-11-01

### Security

- Deleted notebooks reject empty-page/section creation and invitations, including requests that race deletion. Child creation rechecks parent membership and liveness atomically; historical children under a missing or deleted parent reject new objects and invitations.

- Deleted notebooks refuse new attachment and preview uploads, including uploads that race their deletion. A finalization refused after moving its bytes removes the unclaimed file while preserving already-claimed blobs. Historical live attachment rows remain charged to quota until garbage collection completes their notebook deletion and reclaims them.

### Changes

- Web: the Settings gear opens a menu of the Settings sections (Account, Phones & apps,
  Appearance, Reminders, Colleague keys, Unsent edits; Account and Appearance in the
  administrator console) instead of going straight to Account. Shared UI assets move to ky-ui
  0.11.0.
- Web: Settings moves out of the navigation to a gear button beside Sign out in the account
  footer (and the phone header); Sign out is now an icon button. Settings is tabbed, each tab at
  its own `#/settings/<tab>` address: Account, Phones & apps (linking browsers), Appearance,
  Reminders, Colleague keys and Unsent edits. Appearance is no longer a navigation item; in the
  administrator console it and the password are the Settings tabs behind the same gear. Links to
  the old Settings sections (`#password`, `#link-devices`…) open their tab. Shared UI assets move
  to ky-ui 0.10.0.

## 0.5.0 — 2026-10-28

### Security

- The CSRF token is now bound to its session: `X-CSRF-Token` must equal an HMAC of the session
  cookie under a server key derived from `secrets/pairing.key`. Before, any matching
  `csrf_token` cookie and header passed, so a sibling subdomain that could set a cookie could
  forge state-changing requests. Open sessions get the bound token the next time the web app
  reads `GET /api/v1/auth/session`; other clients that cached the old cookie value must re-read
  the `csrf_token` cookie.
- Password iterations can no longer be lowered by the server. Every password write (setup,
  administrator create and reset, password change, recovery, `user add` with a derived secret on
  stdin) now refuses fewer than 600,000 PBKDF2 iterations (was 100,000). The browser, the MCP
  bridge and the probe refuse to derive at fewer than 600,000, except that the browser still signs
  in once to an older account at 100,000 or more and upgrades it in place
  (`POST /api/v1/auth/login-upgrade`: the verifier and the password copy of the encryption key
  change in one transaction; nothing is revoked). After that, or after any sign-in at 600,000, the
  browser pins the account and refuses fewer. An older account must sign in on the web once before
  the MCP bridge accepts it.
- Content is now bound to where it belongs. Pages, sections, groups, comments, attachment bytes and
  metadata, and notebook names are sealed in a new format (v2) whose AES-GCM associated data names
  the notebook, the object (for comments and attachments, their page) and the kind. Before, every
  object, and attachment bytes, shared one unbound key per notebook, so a malicious server could
  serve page A as page B, an attachment as a page, or one page's comments on another. Existing
  notebooks migrate in the background the next time an owner, admin or editor opens them in the web
  app: objects are re-saved, existing comments and attachments are pinned by the SHA-256 of their
  stored ciphertext in their page, and the notebook's name is rewritten with a marker. From then on
  every web client and MCP bridge that has seen the marker refuses older-format content that is not
  pinned, and a server serving the name from before the marker. Clients and MCP bridges from an
  earlier release write the older format and must be upgraded: after migration, what they write is
  refused (all clients come from this repository's release). Remaining limits are listed in
  DESIGN.md (Encryption): rollback of an object to its own older revision, swaps among one page's
  own comments and attachments, and a browser that never saw the marker.

## 0.4.3 — 2026-10-23

### Upgrade notes

- `docker-compose.yml` no longer trusts every private network as a reverse proxy: the
  `TRUSTED_PROXY_CIDRS` default is now empty. Set it in `.env` to your proxy's own address (for
  example `TRUSTED_PROXY_CIDRS=172.20.0.5/32`) before upgrading. Otherwise every user shares the
  proxy's login rate-limit bucket, and an SSO callback or KySignOn pairing URL derived from the
  request (no redirect URI configured) uses KyNotes' own scheme and host. `GET
  /api/v1/installer/network` shows whether the proxy is trusted.
- `X-Forwarded-Proto` and `X-Forwarded-Host` now count only from a trusted proxy, like
  `X-Forwarded-For`. Before, any client could choose the SSO callback host and the state cookie's
  `Secure` flag when no redirect URI was configured.

### Changes

- Settings → Appearance follows a theme chosen in another tab: the matching card is now checked without a reload. Match system is labelled "Follows device", as in the other Ky products.
- Security: the image is built with Go 1.27.3 (was 1.27.2) for GO-2026-6809: `crypto/x509` now
  distrusts compromised intermediate certificates. `go.mod` sets `toolchain go1.27.3` so
  `go build` from source uses it too.
- The apply-setup and `--check` handover adds `blobTargetConfigured`. `false` means KyNotes
  copies no note ciphertext itself, so the capsule alone is not a full backup.

- New: "Export notebook" downloads the open notebook as a zip of Markdown pages, canvas pages and
  attachments. The browser decrypts and builds it; the server sees nothing new. The file is not
  encrypted, and the browser asks before writing it. `docs/EXPORT.md` describes the layout.
- Tasks can carry dates in their text: `due:2026-11-01`, `repeat:weekly` (also `daily`, `monthly`,
  `yearly`, `every-3-days`, `every-2-weeks`) and `remind:2026-11-01T09:00`, in your browser's time.
  The work queue groups open tasks into Overdue, Today, Upcoming, Later and No date, and shows each
  due date and whether it repeats. Ticking a repeating checklist item adds the next one below it. Turn
  on "Show reminders while KyNotes is open" in Settings to get a notification while a KyNotes tab is
  open; it says only "A task is due" unless you also turn on "Show task text in reminders". Reminders
  that passed with no tab open show as missed in the work queue. Dates and reminders stay inside your
  encrypted pages; the server learns nothing new.
- Optional push reminders: add `push:yes` beside a `remind:` time and turn on "Also remind me when
  KyNotes is closed" in Settings. The browser then sends the server only each reminder's time and an id
  the server cannot link to a task, and at that time the server sends an empty push through your
  browser's push service; the notification says only "A reminder is due". Off by default; the setting
  names what the server and the push service learn. Reminder settings are now per account. The server
  creates `secrets/vapid.key` on first start (migration 0028 adds two tables) and needs outbound HTTPS to
  the browser push services for this feature.
- New: `kynotes-mcp`, a local MCP server that lets an AI agent read one notebook, and with the
  editor role add pages and append text, as its own KyNotes account. It decrypts on your machine;
  the server still sees only ciphertext. It cannot delete or change existing text. Removing the
  agent from the team revokes it. `docs/MCP.md` describes setup.
- Fixed: after restoring your key with a recovery code (or linking this browser, or resetting
  your key), notebooks and pages that could not be read before now appear without a reload.
- The recovery-code text now says when you need the code: no browser holds your key and your
  password cannot open it, as after an administrator resets your password, and always on a single
  sign-on account.
- Fixed: the admin console opens at its top after first-run setup instead of partway down.

## 0.4.2 — 2026-10-16

### Upgrading from 0.4.x

- Back up the data directory first. Migrations 0021 to 0025 run on first start; restore that backup to go back.
- Notebook data written with a password-derived key no longer opens. Start such installs from a fresh data directory.
- Comment endpoints are gone (`PUT /api/v1/comments/{id}`, `GET /api/v1/containers/{id}/legacy`). Remove any client or script that calls them.
- Each browser clears its local note cache and unsent edits once on first load. Send pending edits before upgrading.
- Administrators that also held notes become everyday accounts. If the log then shows `no_active_admin`, run `kynotes-server user add --admin`.
- Stop the server before `user add`, `quota set`, `bootstrap-admin`, `integrity-check` or `consistency-check`.
- Source installs without `docker-compose.build.yml` in `COMPOSE_FILE`: run the snippet in that file once before `up -d`.

### Changes

- Fixed: two concurrent account recoveries with one code could both succeed; now only the first does.
  Resolving a conflict now reaches other clients' sync. A sync page, conflict list, notification list
  or pending-sync list with a row the server cannot read now fails instead of quietly leaving it out,
  and a conflicting save whose copy fails to store answers 500 instead of reporting a kept copy.
- A server killed by SIGKILL, out-of-memory or a crash no longer leaves a lock that stops it from
  starting again. `user add`, `quota set`, `bootstrap-admin`, `integrity-check` and `consistency-check`
  now refuse to run beside the server: stop it first. `restore-data-dir` checks its input and the
  copied database before touching the data directory and keeps the previous contents in
  `.restore-previous-*`; `copy-data-dir` refuses a non-empty destination or one inside the data
  directory. `gc --now` refuses a `--retention` it cannot parse instead of treating it as zero. A sealed
  capsule restore now also revokes paired devices, share links and pending invitations. The container
  health check no longer writes into `/data`.
- Administrator accounts are now separate from everyday accounts. An administrator account manages users,
  teams, single sign-on, backups and the audit log, and cannot open notes; an everyday account cannot reach
  administration. First-run setup creates one of each. A password an administrator set must be changed at
  first sign-in before anything else. Teams an administrator creates belong to an everyday owner, who names
  the notebook, and people an administrator adds receive a team's keys only after one of its owners approves
  them. With single sign-on, the `kynotes.admin` role signs in only to an administrator account. Upgrading
  turns any administrator that also held notes into an everyday account with its notes intact; if that leaves
  no administrator, the server logs `no_active_admin` and `kynotes-server user add --admin` creates one.
- Notebooks are keyed only by their own encryption keys, from the moment they are created; no notebook
  content is ever sealed or opened with a key derived from your password (KyNotes was never released, so
  this is not a migration). The server refuses to store content, a name, an envelope or an upload for a
  notebook until its first key exists, and creating a notebook no longer accepts a name. Every write now
  carries `X-Kynotes-Key-Scheme: shared-v2`. `GET /api/v1/containers/{id}/legacy` and
  `PUT /api/v1/comments/{id}` are removed. Development data: rows written by earlier builds with a
  password-derived key no longer open (start from a fresh data directory), and each browser clears its
  local note cache, unsent-edit queue and pending uploads once on its first load of this version
  (IndexedDB v6), so development browsers lose unsent local edits once. `kynotes-probe` now creates a
  password-wrapped encryption key for its account and keys its notebook before writing.
- Team keys phase 5: personal notebooks now get their own encryption keys, like team notebooks, so the
  server can no longer read them and changing your password no longer makes them unreadable. Each
  notebook gets its key when you create it. A one-time recovery code, shown once in your browser, gets your
  key back on a new browser when no other browser has it; the server keeps only a copy it cannot open.
  An administrator password reset no longer deletes your encryption key. If you lose every browser and
  the code, Settings can reset your key, and your personal notebooks are lost. Writing now needs your
  encryption key on that browser: accounts still on an administrator-set password change it first, and
  single sign-on accounts save a recovery code before their personal notebooks get keys. Single sign-on
  no longer asks for a "master password": nothing it would unlock exists. An account linked to KySignOn
  never gets a password copy of its key, including through a reset from a local session. An administrator
  password reset also revokes the account's paired device credentials. Team member management and "New
  team notebook" show only to team owners and admins. The creator of a notebook whose key or name failed
  to set up can delete it at any time, as long as it holds nothing. Creating a notebook in a team with
  other members no longer fails. After a reset, edits that were waiting for a notebook's key are never
  sent; Settings lists them under Unsent edits for export. A reset whose answer never reached the browser
  is explained on the next load. Database migration 0025.
- Team keys phase 3c: link a new browser to your account from one you already use. Both screens
  show a six-digit check code; you type the code from the new browser into the one you already use,
  and your encryption key moves only after you confirm it matches on both. KyNotes relays it
  encrypted. Accounts that sign in only through single sign-on can now set up an encryption key
  (confirmed with KySignOn), receive team keys, and, as team owners, share them with "Share keys".
  Browsers on HTTPS store your key encrypted under a browser key that pages cannot export; this does
  not protect it from someone who can read the browser's profile on disk, so use "Forget this device"
  on shared computers (plain-HTTP sites store it unencrypted, and Settings says so). "Forget this
  device" keeps unsent edits until they are sent or discarded. A failed local cache write no longer
  blocks sending an edit. On an account that signs in through KySignOn, changing a password an
  administrator set needs a KySignOn confirmation. Changing your password signs out your other
  sessions and revokes your paired device credentials. Link requests are limited at the device-pairing
  rate (`ratelimit.pairing_per_hour`, own bucket), and collect polls by the new
  `ratelimit.link_poll_per_minute` (default 60; `KYNOTES_RATELIMIT_LINK_POLL_PER_MINUTE`). Migration
  `0024` adds `link_requests` and the step-up scope.
- Team keys phase 3b: invitations send a one-time link, and an invitation from someone who can see
  your encryption key carries the team's keys, so you can read at once. Team member lists show who
  has a key, who is waiting and who has none yet; a member waiting for a key can send an owner a
  request. Settings lists the colleague keys your browser trusts, with fingerprints, and re-trusts a
  changed one; it also exports (as an unencrypted file) or discards edits stranded for a notebook you
  lost. A removed member can be invited again, and removal cancels their pending invitations; a team
  admin can remove an admin it invited; invitation expiry is checked as the invitation is accepted;
  invitation creation and, in a separate bucket, invitation accepts are rate-limited per account
  (`ratelimit.invitation_per_hour`, default 30); expired
  invitations' keys are cleaned up. Refused accepts and admin adds are audited. Migration `0023`
  adds `memberships.invited_by`. The browser's local note cache and save queue are now kept per
  account, so two accounts signed in on one browser never overwrite or read each other's unsent edits.
- Team keys phase 3a: team notebooks are shared end to end. When an owner or admin opens a team
  notebook whose members all have encryption keys, their browser creates the notebook key and
  shares it; members added later get the notebook's history; removing a member replaces the key
  for new content. A member waiting for a key sees the notebook read-only; edits made meanwhile
  wait on the device and are saved under the new key when it arrives. Keys are accepted only from
  an authenticated sender. Browsers remember colleagues' key fingerprints and ask before trusting
  a changed one (Settings shows your own).
  `GET /api/v1/containers` reports `sharedGeneration`; `PATCH /api/v1/containers/{id}` takes
  `keyGeneration` (required on a shared notebook, `409 already_exists` unless current); conflict
  listings report `keyGeneration`.
- Team keys phase 2 (server rules): `POST /api/v1/containers/{id}/key-rotations`, insert-only
  envelopes (own identity re-wrap only), member-self envelope writes, envelope writes and rotations
  behind a local password step-up (SSO sessions refused), the identity-based save gate for rotated
  containers (migration 0022), invitation envelopes and
  `GET /api/v1/users/{id}/identity`. `DELETE /api/v1/admin/teams/{id}/members/{userID}` now
  rotates like owner removal and answers `404 not_found` for a user who is not an active
  non-owner member (it answered 204 before). `kynotes-probe` keeps a random device key in the user
  cache dir (`-device-key` overrides) and revokes its device at the end of each run.
- Team keys phase 1: each local-password user gets an X25519 identity key, created silently at
  login or `/setup` and wrapped under a key derived from the password (migration 0021). Password
  change now re-wraps it; a web bundle from before this release cannot change the password of a
  user who has an identity (`409 identity_rewrap_required`): reload to get the current bundle.
  Accounts whose password an administrator or operator set (admin create or reset,
  `BOOTSTRAP_ADMIN_*`, `user add`) get their identity only after their own password change.
  `POST /api/v1/setup` no longer accepts a plaintext `password`
  (send `authSecret`), and password change shares the step-up lockout.
- `apply-setup --file BUNDLE` configures SSO, SSO-bound admins and backups on a running server
  through the local admin socket `<data_dir>/admin.sock` (mode 0600). It is create-only and
  prints a JSON report. See `docs/INSTALLER.md`.
- `deposit` and `backup-drill` run inside a running server over the same socket and print a JSON
  result; with the server stopped they keep the offline path. An unreachable SSO issuer is now a
  retryable `failed` (exit 1) in `apply-setup`, not `invalid`.
- `docker-compose.yml` names the published, attested image and no longer builds. A source install
  keeps building only if `docker-compose.build.yml` is in its `COMPOSE_FILE` chain; installs from
  before this change have no such line and must run the snippet in `docker-compose.build.yml`
  once before their first `up -d` on this revision, then confirm with `docker compose config
  --images` (`kynotes-server:local` is source; the `ghcr.io` name is published).
- KyNotes Server implementation through the current protocol and deployment
  hardening work.
- Local verification image digest: `sha256:57803753d9700377401a857b10f51e78e767e0b4aecfe73ba6fca2b86f2d36e7`.
