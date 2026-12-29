import { describe, expect, it } from "vitest";

// The workspace has no unit harness: its key wiring is pinned here.
const main = import.meta.glob<string>("./main.tsx", { query: "?raw", import: "default", eager: true })["./main.tsx"];
/** The source of one local function or const in main.tsx, up to the next one at the same indent. */
const block = (start: string) => {
  const from = main.indexOf(start);
  expect(from, start).toBeGreaterThan(-1);
  const rest = main.slice(from + start.length);
  const end = rest.search(/\n {2}(?:async function|function|const|\/\*\*|\/\/) /);
  return start + rest.slice(0, end);
};

describe("workspace keys after P5", () => {
  it("creates every notebook through createNamed and never seals with the login key", () => {
    const create = block("  async function createNamed(");
    // Refused before anything is created, so a refused mint never leaves an unnamed notebook behind.
    expect(create).toContain("if (!(await heldIdentity())) throw new Error(NO_KEY_HERE);");
    expect(create).toContain("if (!recoverable(liveRef.current)) throw new Error(UNRECOVERABLE);");
    expect(create.indexOf("throw new Error(UNRECOVERABLE)")).toBeLessThan(create.indexOf("createKeyed(create,"));
    expect(create.indexOf("throw new Error(NO_KEY_HERE)")).toBeLessThan(create.indexOf("createKeyed(create,"));
    // A failed mint deletes only a notebook that is still blank; one that has its key stays, and is listed (observe.ts createKeyed, M2).
    expect(create).toMatch(/if \(!\(await left\?\.then\(\(\) => true, \(\) => false\)\)\) await deleteBlankContainer\(id\);\n\s+\}, \(kept\) => \{\n\s+unfinished\.current\.delete\(kept\.id\);\n\s+loads\.listed\(\);\n\s+setItems\(/);
    expect(create).toContain("left = deleteBlankContainer(making, true)");
    expect(create).toMatch(/try \{[^}]*encryptContainerMeta\([\s\S]*sendContainerName\([\s\S]*\} catch \(error\) \{\n\s+throw new UnnamedError\(/);
    expect(main.match(/deleteContainer\(/g)).toHaveLength(1); // the person's own delete
    expect(create).toContain("const container = await syncKeys(created, false, () => false, true, people, (result) => { found = unkeyed(result, people); });");
    // Nobody but the people named beforehand gets the first key: none for a notebook of one's own.
    expect(create).toContain("people: ReadonlySet<string> = new Set()");
    const inTeam = block("  async function newTeamWorkspace(");
    // The question comes before the creation (observe.ts createFor), and opening it right after gives nobody else a key.
    expect(inTeam).toContain("(people, changed) => confirm(newTeamNotebook(people, changed)),");
    expect(inTeam).toContain("name, named = new Set(people.map((member) => member.userId)))");
    expect(inTeam).toContain("if (made) await chooseNotebook(made, named);");
    expect(block("  async function chooseNotebook(")).toContain("await selectContainer(container, undefined, true, false, only);");
    expect(block("  async function selectContainer(")).toContain("return await loadContainer(container, route, load.superseded, leaveQueue, keysHere, only);");
    expect(create).toContain("if (!write) throw new UnkeyedError(NOT_KEYED, found.why, found.joined);");
    expect(main.match(/createNamed\(/g)).toHaveLength(4); // the definition, a notebook, a team notebook, one more for a team's people
    // Every creation goes through createNamed.
    const creations = main.split("\n").filter((line) => /newContainer\(floorSink/.test(line));
    expect(creations).toHaveLength(3);
    for (const line of creations) expect(line).toContain("createNamed(");
    expect(main).not.toMatch(/nameUnsharedTeam|renameTeam/);
    expect(main).toMatch(/writeKey\(container, ringsRef\.current\[container\.id\] \?\? noKeys, floor\)/);
  });

  it("seals waiting edits with the identity, and tells the sweep whether the account is recoverable", () => {
    expect(block("  const localKeyFor")).toContain("writeKeyFor(container) ?? (waitingRef.current && { key: waitingRef.current, generation: WAITING_GENERATION })");
    expect(block("  async function syncKeys(")).toContain("recoverable: recoverable(liveRef.current)");
    expect(main).toContain("canWrap: false, recoverable: false, verify }"); // the list's read-only pass never mints
    expect(main.match(/waitingRef\.current\)/g)?.length).toBeGreaterThanOrEqual(3); // ownCopyKeysFor, readyToSend, attachmentStep
    expect(main).toContain("waitingRef.current = identityRef.current && waitingKey(identityRef.current);");
  });

  it("checks the account's identity once per session until it changes (M5)", () => {
    // null means "checked, none": only an unchecked session refetches before a key pass or a creation.
    expect(main).toContain("liveRef.current = live ?? null;");
    expect(main.match(/if \(liveRef\.current === undefined\) await refreshIdentity\(\)/g)).toHaveLength(2);
    expect(main).not.toMatch(/if \(!liveRef\.current\)/);
    // A password change that creates the identity finishes it before the workspace opens, then re-checks it.
    expect(main).toContain("await settleIdentity(name, userID, newKeys);\n        onIdentityCreated();");
    expect(main).not.toMatch(/void settleIdentity\(/);
  });

  it("an approval shares keys for the team and its workspaces with the person approved only, as an SSO steward too", () => {
    expect(block("  async function approve(")).toContain("await reloadTeamMembers(selected, membersForTeam.find((member) => member.userId === userID)");
    const reload = block("  async function reloadTeamMembers(");
    // A password session's passes share with everybody by themselves: nothing narrower is promised there.
    expect(reload).toContain("const only = approved && auth.sso ? new Set([approved.userId]) : undefined;");
    expect(reload).toContain("await syncKeys(entry, false, () => false, approved !== undefined, only,");
    expect(reload).toContain("await listContainers(floorSink).catch((error) => { unlisted = reason(error); return items; })");
    // What is missing afterwards is said once (approvedWithout), and one no ends the questions (passEach).
    expect(reload).toContain("without = approved && leftWithout(result, approved.userId); declined = approved !== undefined && result.plan.kind === \"untrusted\";");
    expect(reload).toContain("if (without === \"identity\") keyless = true;");
    expect(reload).toContain("return declined ? \"stop\" : without === \"key\";");
    expect(reload).toMatch(/const notice = approved && approvedWithout\(approved, left\.map\(.*\), keyless, why, unlisted\);\n\s+if \(notice\) setError\(notice\);/);
  });

  it("never tells an owner to wait for a team owner; copy follows the member list (keyNotices.ts)", () => {
    expect(main).not.toMatch(/once a team owner shares|Waiting for a team owner/);
    expect(main.match(/queuedNotice\(stewardHere\(selected\)\)/g)).toHaveLength(2);
    expect(main).toContain("waitingNotice({ steward: stewardHere(selected),");
    expect(main).toContain("others ? `Sealed this notebook's name with its key: ${name}.` : \"\"");
    // An administrator-set password is changed on ChoosePassword before the workspace opens.
    expect(main).not.toMatch(/adminSetPassword|ADMIN_PASSWORD_FIRST/);
  });

  it("changes the password without a content warning: nothing depends on it", () => {
    expect(main).toContain("passwordChangeProblem(next, confirmation)");
    expect(main).toContain('setStatus("Password changed.");');
    expect(main).not.toMatch(/acknowledged|atRisk|legacyAtRisk|PASSWORD_CHANGE_NOTE|passwordChangedStatus|resealWaitingEdits/);
  });
});

describe("recovery code wiring (P5 Task 8)", () => {
  it("offers restore beside linking, the code card to a held browser, and reset to any account with a key", () => {
    expect(main).toContain('{identityState === "link" && <RecoveryRestore ');
    expect(main.indexOf("<RecoveryRestore ")).toBeGreaterThan(main.indexOf('{identityState === "link" && <LinkThisBrowser '));
    expect(main).toContain('{identityState === "held" && <RecoverySetup ');
    // A password session types its password for the reset; an SSO session confirms with KySignOn.
    expect(main).toContain("password={sso ? undefined : passwordReset(username)}");
    expect(main).toContain("exportWaiting={exportWaiting}");
  });

  it("re-reads the identity and the notebooks after a link, restore, reset or saved code", () => {
    expect(main).toContain("onIdentityChanged={afterIdentityChange}");
    expect(main).toContain(".finally(afterIdentityChange); }}");
    // A key pass alone left the names and items it could not decrypt hidden until a reload.
    const after = block("  const afterIdentityChange");
    expect(after).toContain("void refreshIdentity().then(() => loadContainers(), () => undefined);");
    expect(after.indexOf('setError("")')).toBeLessThan(after.indexOf("loadContainers()"));
    expect(main).not.toContain("refreshIdentity().then(() => refreshKeys.current()");
    expect(main).not.toMatch(/onLinked\(identity\)/);
    // The first SSO browser is shown its code right away.
    expect(main).toContain('if (settled.kind === "held") { setRecoveryPrompt(true); openSettings("account"); }');
    expect(main).toContain('const recoveryNudge = identityState === "held" && live && !live.recoveryId && !recoveryDismissed && (');
    expect(main).toContain('<div className="recovery-notice-body" role="status">{RECOVERY_MISSING}');
  });

  it("tells users and administrators that a reset keeps the key and the recovery code restores it", () => {
    expect(main).toMatch(/const FORGET_DEVICE = `[^`]*enter your recovery code[^`]*\$\{names\.account\} have no password copy/);
    const adminConsole = import.meta.glob<string>("./components/AdminConsole.tsx", { query: "?raw", import: "default", eager: true })["./components/AdminConsole.tsx"];
    expect(adminConsole).toContain("All existing sessions and paired device credentials were revoked.");
    expect(adminConsole).toMatch(/RESET_DONE = `Password reset\.[^`]*keeps its encryption key[^`]*recovery code[^`]*\$\{names\.account\} gets no password copy back/);
    expect(adminConsole).toContain("alert(RESET_DONE)");
    expect(main).not.toMatch(/encryption identity was deleted|an administrator reset removes it/);
  });

  it("never asks a single sign-on session for a password; a refused password lets no one in (I1)", () => {
    expect(main).toContain("if (res.user.accountKind === \"admin\" || res.passwordChangeRequired) {");
    expect(main).toContain("if (res.sso) {\n          const borrowed = await openVaultFor(res.user.username, res.user.id, res.exportOnly);\n          if (borrowed) noteBorrowed();\n          setAuth({ username: res.user.username, authSecret: \"\", user: res.user, sso: true, exportOnly: res.exportOnly, borrowed, organizationStatus: res.organizationStatus });\n          return;\n        }\n        setSessionUser(res.user);");
    expect(main.indexOf("res.passwordChangeRequired) {")).toBeLessThan(main.indexOf("if (res.sso) {"));
    expect(main).not.toMatch(/master password|Master Password|note-encryption keys|storeDeviceKey|getDeviceKey/);
    const submit = block("  async function submit(");
    expect(submit).not.toMatch(/sso: true/);
    expect(submit.match(/catch/g)).toHaveLength(1); // the error shown on the form; no fallback sign-in
    expect(submit).toContain("const result = await login(activeName, authSecret);");
    // Only an everyday account on its own password keeps a vault record, after the server accepted the password.
    expect(submit).toContain("if (everyday && !result.passwordChangeRequired) {\n        await rememberAfter(async () => result, activeName);");
  });

  it("a reopened password session holds no login secret: it steps up by asking, and background passes never ask", () => {
    expect(main).toContain("if (await vaultReady(res.user.username)) setAuth({ username: res.user.username, authSecret: \"\", user: res.user });");
    expect(main).toContain("asked.current ??= stepUpAsking(auth.username).then((secret) => { onAuthSecret(secret); return secret; });\n      try { await stepUp(await asked.current); } catch (error) { asked.current = undefined; throw error; }");
    expect(main).toContain("canWrap: share || (!only && !auth.sso && (!background || auth.authSecret !== \"\"))");
  });

  it("asks stewards to approve administrator-added members and to name a team an administrator created", () => {
    expect(main).toContain("const UNNAMED_TEAM = \"An administrator created this team notebook for you. Name it so its members can find it.\";");
    expect(main).toMatch(/approvalText = \(name: string\) => `\$\{name\} was added by an administrator\. They get this notebook's keys only after you approve them\.`/);
    expect(main).toContain("teamSteward && membersForTeam.filter((member) => member.approved === false)");
    expect(main).toContain("await approveMember(");
  });

  it("shows member management and team notebooks only to stewards, from the server's member list (M1)", () => {
    expect(main).toContain("const teamSteward = !auth.exportOnly && stewardOf(membersForTeam, auth.user.id) === true;");
    expect(main).toContain('{selected.kind === "team" && teamSteward && <button className="quiet" onClick={() => { closeMenu("notebook-menu"); void invite(selected); }}>Add person</button>}');
    expect(main).toContain('{selected.kind === "team" && teamSteward && <button className="quiet" disabled={busy} onClick={() => { closeMenu("notebook-menu"); void newTeamWorkspace(selected); }}>Create team notebook</button>}');
    expect(main).toContain("{teamSteward && member.userId !== auth.user.id && (");
  });

  it("offers a new team notebook on hosted only, and says when it has one member", () => {
    expect(main).toContain('{auth.hosted && <button className="new-workspace personal-create" aria-label="＋ New team notebook" disabled={busy || auth.exportOnly} onClick={() => void newTeam()}>');
    expect(main).toContain('{!selected && !queueMode && auth.hosted && (\n                  <button className="secondary" disabled={busy || auth.exportOnly} onClick={() => void newTeam()}>New team notebook</button>');
    expect(main).toContain('{auth.hosted && selected?.kind === "team" && teamSteward && membersForTeam.length === 1 && selected.metaVersion > 0 && (');
  });

  it("never sends an edit sealed for a key a reset replaced, and explains an unanswered reset (M4, M5)", () => {
    expect(block("  async function drainNow(")).toContain(".filter((item) => item.owner === auth.user.id).filter((item) => !item.previousKey);");
    expect(main).toContain("onReset={(next) => { void retireWaitingEdits(next)");
    expect(main).toContain("setResetUnfinished(unfinishedReset(local, live, sent));");
    expect(main).toContain("noteReset: (publicKey) => noteResetSent(auth.username, auth.user.id, publicKey)");
    expect(main).toContain("{resetUnfinished && <div className=\"conflict-banner\" role=\"status\">{RESET_UNFINISHED} <button className=\"secondary\" onClick={() => { if (confirm(FORGET_DEVICE)) onForgetDevice?.(); }}>Forget this device</button></div>}");
  });

  it("renders waitingHeld from state set with the waiting key, never from the ref (N2)", () => {
    expect(main).toContain("waitingRef.current = identityRef.current && waitingKey(identityRef.current);\n      setWaitingHeld(Boolean(waitingRef.current));");
    expect(main).toContain("waitingHeld={waitingHeld}");
    expect(main).not.toMatch(/=\{[^}]*waitingRef\.current/); // no JSX prop reads the ref during render
  });
});

describe("save queue wiring", () => {
  it("runs the queue drain in the save chain, never beside a live save", () => {
    expect(block("  function drainQueue(")).toContain("void chained(drainNow);");
    expect(block("  function save(")).toContain("return chained(");
    expect(main.match(/saveChain\.current\.then\(/g)).toHaveLength(1); // only chained() appends
  });

  it("clears after a save only the queued copy this tab wrote", () => {
    expect(main).not.toMatch(/clearQueuedSave\(auth\.user\.id, (note\.)?id\)/);
    // Live pages, non-open objects and drains settle the exact encrypted entry;
    // the storage regressions verify bytes/base/generation/timestamp CAS.
    for (const method of ["saveNow", "writeObject", "drainNow"]) {
      expect(block(`  async function ${method}(`)).toContain("settleDraft(item, result.version)");
    }
  });

  it("does not autosave a page in conflict, and keystrokes do not restart the 15 s autosave", () => {
    expect(main).toContain("const autosaving = dirty && selectedNote !== null && !conflicted.has(selectedNote.id);");
    expect(main).toContain("}, [selectedNote?.title, selectedNote?.body, autosaving]);");
    expect(main).toContain("}, [selectedNote?.id, autosaving]);");
    expect(main).not.toContain("}, [selectedNote, dirty]);");
  });

  it("says when a notebook load could not read an object instead of dropping it silently", () => {
    const read = block("  async function readContainerObjects(");
    expect(read).toContain("unreadable += 1;");
    expect(read).not.toContain("Ignore an invalid local draft");
    const load = block("  async function loadContainer(");
    // While a shared notebook's keys are missing the read-only notice explains what waits for them; what is damaged is reported all the same.
    expect(load).toContain("setUnread(objects.keyless);");
    expect(load).toContain("const damaged = objects.unreadable - (keyed.sharedGeneration === 0 ? 0 : objects.keyless);");
    expect(load).toContain("const older = keyed.sharedGeneration > 0 && writeKeyFor(keyed) ? objects.keyless : 0;");
    expect(read).toContain("noKey = keyMissing(container, ringsRef.current[container.id] ?? noKeys, object.keyGeneration, floorFor(container) ?? NO_FLOOR);");
    expect(read).toContain("if (noKey) keyless += 1;");
  });

  it("revokes the object URLs the editor resolved when the page closes", () => {
    expect(block("  async function resolveFileUrl(")).toContain("resolvedURLs.current.push(objectURL);");
    expect(main).toContain("resolvedURLs.current.forEach((url) => URL.revokeObjectURL(url));");
  });

  it("an automatic notebook load never closes a work queue opened before it finished", () => {
    expect(block("  async function loadContainer(")).toContain("if (leaveQueue) setQueueMode(false);");
    expect(main.match(/setQueueMode\(false\)/g)).toHaveLength(1);
    expect(main).toContain("await selectContainer(start, start.id === route.container ? route : undefined, false);");
    expect(main.match(/selectContainer\([^)]*, false\)/g)).toHaveLength(1); // only the sign-in / reload load
    // A queue opened before the notebook list arrived is rebuilt from it.
    expect(main).toContain("if ((reminderPrefs.enabled || reminderPrefs.push || queueMode) && items.length) void loadWorkQueue()");
  });
});

describe("sharing keys after somebody joined", () => {
  it("shares on a click for the people named beside the button only, and only while that notebook is open", () => {
    const click = block("  async function shareKeysNow(");
    expect(click).toContain("const named = new Set(keyMembers?.containerID === open.id ? keyMembers.waiting.map((member) => member.userId) : []);");
    expect(click).toContain("await syncKeys(open, false, superseded, share, named)");
    expect(click).not.toContain("declinedKeys");
    const pass = block("  async function syncKeys(");
    expect(pass).toContain("wrap: (at, rows) => sendEnvelopes(at, rows, left), rotate: (at, rows) => sendNextKey(at, rows, left)");
    expect(pass).toContain("verify, only }");
    // Nothing is awaited between the last look at which notebook is open and what is said beside it.
    const said = pass.slice(pass.indexOf("if (!superseded() && (loadingContainerID.current ?? selectedRef.current?.id) === container.id) {"), pass.indexOf("setKeyNotice(notice);"));
    expect(said).toContain("setKeyMembers(");
    expect(said).not.toContain("await");
    expect(pass).toContain("await keyNoticeFor(result, fresh, !background, share)");
    expect(click).toContain("if (!(superseded() || err instanceof SupersededError || err instanceof PageGoneError)) setIdentityRefusal(");
    // Asked again right before each dialog, after the fingerprints were computed; all name the notebook.
    const ask = block("  function confirmChangedKeys(");
    expect(ask.match(/if \(left\(\)\) return false;\n\s*const \w+ = confirm\(`[^`]*\$\{notebook\}/g)).toHaveLength(2);
    expect(ask).toMatch(/if \(left\(\)\) return false;\n\s*if \(confirm\(newHolderQuestion\(change\.member, notebook\)\)\) continue;/);
    expect(ask.match(/confirm\(/g)).toHaveLength(3);
    // Comparing shares only where the button says so.
    expect(main).toContain("onClick={() => void shareKeysNow(compareShares)}>{compareLabel(Boolean(auth.sso), compareShares)}</button>");
  });

  it("opens an unlocked notebook in place and reads no other one again", () => {
    const opened = block("  async function openUnlocked(");
    expect(opened).not.toContain("loadContainers(");
    expect(opened).toContain("await selectContainer(listed, { container: listed.id, section: sectionID, page: selectedNoteRef.current?.id }, false, true);");
    expect(block("  async function loadContainer(")).toContain("const keyed = keysHere ? container : await syncKeys(container, false, superseded, false, only, (");
  });

  it("what is queued starts a full key pass only when one can bring the key", () => {
    const pass = block("  async function passToSend(");
    expect(pass).toContain("if (!auth.sso || !floorFor(container) || writeKeyFor(container)) return pass();");
    // Only what a pass really opened counts, never what a look has seen (ownSeen).
    expect(pass).toContain("passUnlessSame(container, ownOpened.current.get(container.id), heldIdentity,");
    expect(main.match(/ownOpened\.current\.set\(/g)).toHaveLength(1);
    // A pass that stopped or left the current key closed takes the last one's word back.
    expect(block("  async function syncKeys(")).toMatch(/const opened = identity && openedOwn\(result, identity\.deviceId\);\n\s+if \(opened === undefined\) ownOpened\.current\.delete\(container\.id\);\n\s+else ownOpened\.current\.set\(container\.id, opened\);/);
    expect(main.match(/passToSend\(/g)).toHaveLength(3); // its definition, the drain, an upload
  });

  it("a notebook that is gone ends its wait: the line, the look and the reset notice", () => {
    expect(block("  function dropWaiting(")).toContain("setGoneNotebook(containerID);");
    expect(main.match(/gone: goneNotebook === \w+\.id/g)).toHaveLength(2);
    expect(main).toContain("goneNotebook !== selected.id && keyMembers?.containerID === selected.id ? resetNotice(");
    // A pass that works again, after an answer that was wrong, takes it back.
    expect(block("  async function syncKeys(")).toContain('setGoneNotebook((value) => (value === container.id ? "" : value));');
  });

  it("a closed workspace, or one whose sign-out began, asks, keeps and raises nothing", () => {
    expect(main).toContain("const over = () => closed.current || pageSessionLeaving();");
    expect(main).toContain("const keyAPI: KeyAPI = whileThere<KeyAPI>({");
    expect(main).toContain("const pinStore: PinStore = whileThere<PinStore>({");
    // Every floor a pass raises goes through the one check.
    expect(main.match(/\braiseFloorIn\(/g)).toHaveLength(1);
    expect(main.match(/\braiseFloorIn\b/g)).toHaveLength(3); // its import, a comment and that call
  });
});

describe("content v2 refusal point", () => {
  it("server copies open v1 only before the marker, and the pinned marker is loaded before any read", () => {
    const read = block("  async function readContainerObjects(");
    expect(read).toContain("const v1 = !migrated.current.has(container.id);");
    expect(read).toContain(": await server(v1).then(");
    const load = block("  async function loadContainer(");
    expect(load.indexOf("if ((await pinStore.loadKeyState(keyed.id)).objects === 2) migrated.current.add(keyed.id);")).toBeGreaterThan(-1);
    expect(load.indexOf("loadKeyState(keyed.id)")).toBeLessThan(load.indexOf("readContainerObjects(keyed)"));
    // A pinned notebook's name without the marker is refused, as a rollback.
    expect(block("  async function listedName(")).toContain("return migrated.current.has(container.id) && meta.objects !== 2 ? null : meta.name;");
    expect(block("  async function loadContainers(")).toContain("if (name === null) olderMeta = true;");
    expect(block("  async function openUnlocked(")).toContain("if (name === null) setError(OLDER_META);");
  });

  it("opens with v1 forced on only this browser's own copies, the name it then judges, and the pre-marker pass", () => {
    const lines = main.split("\n").filter((line) => /(?:decrypt\w+|openObject)\(key[^;]*, true\)/.test(line));
    expect(lines.length).toBeGreaterThan(0);
    for (const line of lines) expect(line).toMatch(/cached!?\.payload, true|item\.payload, true|old, item\.containerID|fromBase64\(container\.metaCiphertext\), true|decryptAttachment\(key, container\.id, pageID, bytes, true\)/);
    expect(block("  async function childPins(")).toContain("decryptAttachment(key, container.id, pageID, bytes, true)");
  });
});

describe("hostile-review pass 2 wiring", () => {
  it("never reopens a page under a notebook that is no longer the open one", () => {
    // A comment reply or a page creation that resolves after a notebook switch must not reopen its page:
    // the next autosave would seal it with the other notebook's key.
    const select = block("  async function selectNote(");
    expect(select).toContain("if (container && (loadingContainerID.current ?? selectedRef.current?.id) !== containerID) return false;");
    const create = block("  async function newNote(");
    expect(create.indexOf("(loadingContainerID.current ?? selectedRef.current?.id) !== selected.id")).toBeGreaterThan(create.indexOf("await createObject(selected.id)"));
    expect(create.indexOf("(loadingContainerID.current ?? selectedRef.current?.id) !== selected.id")).toBeLessThan(create.indexOf("patchNotes("));
  });

  it("says saved after a section's conflict only when nothing else waits", () => {
    expect(block("  async function writeObject(")).toContain('if (payload.type !== "page" && await takeServerStructure(held)) await savedIfNothingWaits().catch(() => undefined);');
    expect(block("  async function savedIfNothingWaits(")).toContain("if (!(await pendingSaves()).filter((item) => item.owner === auth.user.id).length) setSyncStatus(\"saved\");");
  });
  it("queues nothing and sends nothing in an export-only session", () => {
    expect(main).toContain("const writer = (role: string) => !auth.exportOnly && (");
    expect(block("  function drainQueue(")).toContain("if (draining.current || auth.exportOnly) return;");
    expect(block("  async function resumeUploads(")).toContain("if (drainingUploads.current || auth.exportOnly) return;");
  });

  it("never retries forever an edit this user may no longer make", () => {
    expect(main).toContain('(error.code === "not_found" || error.code === "forbidden")');
  });

  it("never reports a drain with a gone edit as saved", () => {
    expect(main).toContain("if (queuedItem.gone || queuedItem.conflicted || sameDraft(heldConflicts.current.get(queuedItem.id), queuedItem)) {\n          if (queuedItem.gone || !(await takeServerStructure(queuedItem))) attention = true;\n          continue;");
  });

  it("refuses page and section writes for a role that cannot make them", () => {
    expect(block("  async function saveNow(")).toContain("if (!selected || !writer(openRoleRef.current)) return undefined;");
    for (const start of ["  async function remove(", "  async function placePage(", "  function movePage(", "  function indentPage(", "  async function newNote("]) {
      expect(block(start), start).toContain("readOnly()");
    }
  });
});
