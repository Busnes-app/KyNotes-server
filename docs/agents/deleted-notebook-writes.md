## Deleted notebook write admission

Empty object creation and invitations recheck the live container and the caller's current
writer/steward role inside their immediate transaction (`memberTx`). A notebook deleted
before that transaction, including deletion during body admission, takes no new page,
section/group object or invitation. Child creation also rechecks the live parent's
steward role in that transaction before inserting or copying memberships. `memberTx`
refuses historical children whose parent is absent or deleted, and so does `checkRole`, the check of
every other content change (both read `liveMember`). Existing content, name
and key gates remain in force.
Verify `TestDeletedNotebookRefusesContentKeysAndInvitations`,
`TestInvitationRacingNotebookDeletionIsRefused`, `TestNewPageRacingNotebookDeletionIsRefused`,
`TestChildCreationRacingParentDeletionIsRefused` and
`TestHistoricalOrphanRefusesObjectsAndInvitations`.

- PQC Wave 1: `docs/PQC.md` owns identity/envelope/linking formats and upgrade workflow.
  Verify `TestPQ*`, the full Go race suite (including MCP), browser tests/build and
  browser team-key checks. `scripts/build-pqwasm.sh` generates ignored runtime assets
  from the pinned module/toolchain; run it before direct Go builds. Throwaway browser and image checks explicitly empty both push-relay URLs. `make build/test`
  and browser prebuild/pretest do this. Keep CI Go setup before browser checks and
  build WASM inside both reproducibility-check source trees. Root owns these contracts;
  `docs/AGENTS.md` owns the user-manual chapter that explains the upgrade.

- PQ keyrings accept classical envelopes only below the observed write generation; browser and MCP tests guard this downgrade boundary. The server imports `internal/keyprotocol` public framing/validation only; `TestNotLinkedIntoServer` must continue excluding private `teamkeys`/`notecrypto` helpers.
