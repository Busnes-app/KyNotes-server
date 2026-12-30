import { describe, expect, it } from "vitest";

const sources = import.meta.glob<string>(["./main.tsx", "./appKeyring.ts"], { query: "?raw", import: "default", eager: true });
const main = sources["./main.tsx"];
const keyring = sources["./appKeyring.ts"];

// Source-level wiring checks, the repo's convention for what the browser harness does not reach (workspaceWiring.test.ts).
describe("hosted keyring wiring", () => {
  it("unlocks a hosted member before any workspace mounts, and locks every surface without a key", () => {
    expect(main.indexOf("res.sso && res.keyringScope")).toBeGreaterThan(-1);
    expect(main.indexOf("res.sso && res.keyringScope")).toBeLessThan(main.indexOf("if (res.sso) {"));
    expect(main).toContain("if (auth?.keyringLocked) return <KeyringLocked");
    expect(main.indexOf("if (auth?.keyringLocked)")).toBeLessThan(main.indexOf("return auth ? ("));
  });
  it("offers to store the key again only after a fresh subkey failed on the copy, and marks nothing before the reload", () => {
    const offer = main.slice(main.indexOf("async function offerStoreAgain("), main.indexOf("async function unlockHosted("));
    expect(offer).toContain("if (!held || !live || !sameBytes(held.publicKey, fromBase64(live.publicKey))) return;");
    expect(offer).not.toMatch(/markFromKeyring\(username|storeIdentityKey/);
    const steps = ["await unmarkFromKeyring(userID);", "await storeKeyAgain(kek, scope, held, pageSessionMark(),", "location.reload();"].map((text) => offer.indexOf(text));
    expect(steps).not.toContain(-1);
    expect(steps).toEqual([...steps].sort((a, b) => a - b));
    expect(main).toContain('if (why === "decrypt_failed" && unlocked.fresh && !readOnly) await offerStoreAgain(');
    expect(main.match(/offerStoreAgain\(/g)).toHaveLength(2);
  });
  it("marks the key only after it carries this session and the server still names that one", () => {
    const unlock = main.slice(main.indexOf("async function unlockHosted("), main.indexOf("const signedOutPage ="));
    const steps = ["await noteKeySession(userID, keyring.mark)", "await unlockKek(", "await keyringIdentity(", "await storeIdentityKey(", "const stands = await pageSessionStands();", "if (stands === false) return startAnew();", "if (stands) await markFromKeyring("].map((text) => unlock.indexOf(text));
    expect(steps).not.toContain(-1);
    expect(steps).toEqual([...steps].sort((a, b) => a - b));
    expect(main.match(/\bmarkFromKeyring\(/g)).toHaveLength(1);
  });
  it("wipes the cached app key on sign-out and on a 401, never on a network error", () => {
    // A stalled wipe holds the sign-out at most KEY_WIPE_MS; the fresh page wipes again.
    expect(main).toContain("    const wipe = Promise.all([wipeKek(mark), key && releaseKey(key, mark), again]);\n    closeMemoryVault();\n    await within(wipe, KEY_WIPE_MS);\n    clearFloors();\n    setAuth(null);");
    expect(main).toContain("error instanceof APIRequestError && error.status === 401) {\n          if (pending.length) {\n            for (const mark of pending) clearSignOutPending(mark);\n            setEnding(null);\n          }\n          if (pending.length || signedOutPage || staysSignedOut()) setSignedOut(true);\n          else if (isBorrowed()) stopExport(true);\n          if (error.endedSession || keysOwed().length) return endedElsewhere(error.endedSession ?? \"\");\n          // Also what finishes a sign-out's wipe that its page left running. On the page a sign-out\n          // loaded, a wipe that fails again is said: the key is still in this browser.\n          if (!pending.length && !signedOutPage) return void forgetKeyring();\n          return void removed(wipeKeyring).then((ok) => keepKey(keptAfter(ok, \"removed\")));\n        }");
  });
  it("removes the key of a session the server ended before any sign-in starts, and starts none where it stays", () => {
    const ended = main.slice(main.indexOf("const endedElsewhere = async"), main.indexOf("applyStoredTheme();"));
    const steps = ["const fate = await settleOwedKeys(ended);", "const wiped = await removed(wipeKeyring);", "early.current?.close();", 'if (ended && typeof BroadcastChannel', "keepKey(keptAfter(wiped, fate));", 'if (wiped && fate === "removed") return;', 'setSignedOut((value) => value || "ended");'].map((text) => ended.indexOf(text));
    expect(steps).not.toContain(-1);
    expect(steps).toEqual([...steps].sort((a, b) => a - b));
    // The start-up check waits for it: the sign-in page comes after (.finally(() => setChecking(false))).
    expect(main).toContain('return endedElsewhere(error.endedSession ?? "");');
    // One still owed goes before the next sign-in's key comes, also an administrator's, and every hosted sign-in says it uses the key.
    const opening = main.slice(main.indexOf("openSession()\n      .then("), main.indexOf("}, [attempt]);"));
    const settled = opening.indexOf("await settleOwedKeys();");
    expect(settled).toBeGreaterThan(opening.indexOf("if (!res.user?.username) return"));
    expect(settled).toBeLessThan(opening.indexOf('if (res.user.accountKind === "admin"'));
    expect(settled).toBeLessThan(opening.indexOf("await openVaultFor("));
    expect(main).toContain("mark: pageSessionMark() };\n  await noteKeySession(userID, keyring.mark).catch(() => undefined);");
  });
  it("keeps nothing of an export-only sign-in in a browser that held no key of the account", () => {
    const vault = main.slice(main.indexOf("async function openVaultFor("), main.indexOf("let hostedOpening"));
    expect(vault).toContain("if (exportOnly && !(await loadIdentityRecord(username, userID).catch(() => undefined))) {\n    openMemoryVault(username);\n    return true;");
    expect(main).toContain("const borrowed = await openVaultFor(res.user.username, res.user.id, res.exportOnly);\n          if (borrowed) noteBorrowed();\n          const keyringLocked = await openHostedKeyring(res.user.username, res.user.id, res.keyringScope, res.exportOnly, borrowed);");
    expect(main).toContain("unlockKek({ scope, csrf: csrfToken, restart, persistKek: !borrowed, ended: signedOutMeanwhile, replaced: unsure })");
    expect(main).toContain('const unsure = async () => keyring.mark !== "" && !(await pageSessionStands());');
    expect(main.match(/[^y]openVault\(/g)).toHaveLength(1); // only there
    // From then on no sign-in of this tab opens an ordinary vault by itself: decided before openVaultFor and on a 401.
    expect(main).toContain("if (res.sso && isBorrowed() && !res.exportOnly) return stopExport(true);");
    expect(main.indexOf("if (res.sso && isBorrowed()")).toBeLessThan(main.indexOf("await openVaultFor("));
    // A page that stays asks once itself whether the session was ended; a reload asks as it starts.
    expect(main).toContain("if (!on || exportRunning) return;\n      if (!borrowedHere && !exportResult) return location.reload();\n      stopExport(borrowedHere);\n      void sessionWasEnded().then((ended) => ended ? endedElsewhere(ended) : undefined);");
    expect(main).toContain("<ExportOver {...exportOver} notice={keptNotice} />");
  });
  it("signs out keys first, asks before leaving waiting changes, and never reports a sign-out the server did not finish", () => {
    const out = main.slice(main.indexOf("const signOut = async"), main.indexOf("const signOutHere"));
    const step = (text: string) => { const at = out.indexOf(text); expect(at, text).toBeGreaterThan(-1); return at; };
    // Ask (an unknown count still asks), mark the sign-out pending, tell the other tabs, then drop the key and the view, then the server.
    const order = ["signOutQuestion(owner ? await waitingChanges(owner) : 0, stays === \"removed\" ? undefined : stays)", "if (question && !confirm(question)) return;", "const mark = pageSessionMark();", "leavePageSession();", "if (auth?.sso) noteSignedOut();", "markSignOutPending(mark, pageSessionHardExpiry());", 'account.current?.postMessage("");', "await within(wipe, KEY_WIPE_MS);", "setAuth(null);", "finishSignOut(mark, wipe);"].map(step);
    expect(order).toEqual([...order].sort((a, b) => a - b));
    const finish = main.slice(main.indexOf("const finishSignOut"), main.indexOf("useEffect(() => {\n    applyStoredTheme();"));
    // Only the server's answer clears the flag, and only this sign-out's (a later sign-out's stays). A confirmation
    // loads a fresh page after the key wipe (leaveSignedOut), which checks the session before it says "You signed
    // out"; another sign-in the server kept reloads as that account; a failure says so. The push clean-up is capped.
    expect(finish).toContain("const finishSignOut = (mark: string, wipe = wipeKek(mark), flag = mark, again = false) => {");
    expect(finish).toContain("void within(dropPushSubscription(), PUSH_CLEANUP_MS).then(() => endServerSession(mark, again)).then((ended) => {\n      clearSignOutPending(mark);\n      // The browser now holds another sign-in, which the server kept: show that account, never \"You signed out\".\n      if (ended === \"changed\") return recheck();\n      clearSignOutPending(flag);\n      return leaveSignedOut(wipe, (url) => { if (!sharedLink) location.replace(url); });\n    }, () => setEnding(\"failed\"));");
    expect(finish).not.toContain("setSignedOut(true)");
    expect(finish).toContain("const recheck = () => {\n    setEnding(null);\n    setSignedOut(false);\n    setChecking(true);\n    location.reload();\n  };");
    // A reload while it is pending finishes it, but only for the session it was set for (pendingSignOutStep, by the
    // server's mark, never the account): a later sign-in drops the flag and opens. A strange 200 or no answer keeps
    // the notes closed; Try again checks the session again before ending anything.
    const start = main.slice(main.indexOf("applyStoredTheme();"), main.indexOf("}, [attempt]);"));
    expect(start).toContain("openSession()\n      .then(async (res) => {\n        checked = true;\n        if (pending.length) {\n          const step = pendingSignOutStep(pending, res);\n          if (step !== \"open\") listened();\n          if (step === \"closed\") return void setEnding(\"failed\");\n          const finishing = step === \"finish\" ? (res.sessionMark as string) : \"\";\n          // Every other flag names a session this browser no longer holds.\n          for (const mark of pending) if (mark !== finishing) clearSignOutPending(mark);\n          if (finishing) return void finishSignOut(finishing);\n          setEnding(null);\n        }\n        if (!res.user?.username) return listened();");
    // The fresh page a sign-out loaded listens before its session check and says "You signed out" only on a 401;
    // a session it finds opens. Its address (anyone can send it) wipes nothing: only a 401 does, which also
    // finishes a wipe the sign-out's page left running, and a sign-in found meanwhile keeps its key.
    expect(start).toContain("if (!event.data) follow();\n      else if (!checked) location.reload();");
    expect(start.indexOf("early.current = typeof")).toBeGreaterThan(-1);
    expect(start.indexOf("early.current = typeof")).toBeLessThan(start.indexOf("openSession()"));
    expect(main).toContain("const signedOutPage = new URLSearchParams(location.search).has(SIGNED_OUT_PARAM);");
    expect((start.match(/forgetKeyring\(\)/g) ?? []).length).toBe(1);
    expect(start).toContain("if (pending.length || signedOutPage || staysSignedOut()) setSignedOut(true);\n          else if (isBorrowed()) stopExport(true);\n          if (error.endedSession || keysOwed().length) return endedElsewhere(error.endedSession ?? \"\");\n          // Also what finishes a sign-out's wipe that its page left running. On the page a sign-out\n          // loaded, a wipe that fails again is said: the key is still in this browser.\n          if (!pending.length && !signedOutPage) return void forgetKeyring();\n          return void removed(wipeKeyring).then((ok) => keepKey(keptAfter(ok, \"removed\")));");
    // Only the start-up check names the page's session (a later read never does, api.test.ts).
    expect((main.match(/openSession\b/g) ?? []).length).toBe(2); // the import and the start-up check
    expect(start).toContain("if (pending.length) return void setEnding(\"failed\");\n        // Any other failure");
    expect(main).toContain("const retrySignOut = () => {\n    if (!signOutsPending().length) return finishSignOut(pageSessionMark(), undefined, undefined, true);\n    if (signOutsPending().includes(NO_MARK)) return finishSignOut(pageSessionMark(), undefined, \"\", true);\n    setChecking(true);\n    setAttempt((n) => n + 1);\n  };");
    expect(main).toContain("<SignOutUnfinished pending={ending === \"pending\"} keyHere={kept !== null} onRetry={retrySignOut} />");
    expect(main.indexOf("if (ending) return <SignOutUnfinished")).toBeLessThan(main.indexOf("if (auth?.passwordChangeRequired)"));
    // Every sign-out path goes through it; a deliberate sign-in clears the mark.
    expect(main).not.toMatch(/\.then\(logout\)|endServerSession\)\.then\(\(\) => forgetKeyring/);
    expect((main.match(/onLogout=\{signOutHere\}/g) ?? []).length).toBe(4);
    expect(main).toContain("onForgetDevice={() => void signOut(auth.user.id, auth.username)}");
    expect(main).toContain("onForgetDevice={(username) => void signOut(sessionUser?.id, username)}");
    expect(main).toContain("onLogin={(next) => { clearSignOutPending(); keepKey(null); setAuth(next); }}");
    // And once more after the other tabs were told: what one of them wrote since goes too.
    expect(out.indexOf("removed(() => clearDeviceKey(forget, auth?.user.id ?? sessionUser?.id, mark))")).toBeGreaterThan(out.indexOf('account.current?.postMessage("");'));
    // Forget this device: the key goes first, before anything signs out, and only a removal that finished
    // signs out; a failed or blocked one (removed, KEY_WIPE_MS) is never swallowed.
    const forget = ["if (question && !confirm(question)) return;", "if (forget !== undefined) {\n      if (!(await removed(() => clearDeviceKey(forget, owner)))) return void setStuck({ owner, username: forget });", "const mark = pageSessionMark();"].map(step);
    expect(forget).toEqual([...forget].sort((a, b) => a - b));
    expect(out).not.toContain(".catch(() => undefined)");
    expect(main.indexOf("if (stuck)")).toBeLessThan(main.indexOf("if (auth?.passwordChangeRequired)"));
    // Other tabs open the signed-out page on the empty message and finish the sign-out there.
    expect(main).toContain("channel.onmessage = (event) => { if (!event.data) follow(); else if (event.data !== signedIn) location.reload(); };");
    // What a tab shows and holds goes before it leaves: the server may be slow with the next page. A shared link's page
    // stays where its key is, and one the browser kept for Back is loaded again.
    const follow = main.slice(main.indexOf("const follow = () => {"), main.indexOf("applyStoredTheme();"));
    const left = ["leavePageSession();", "closeMemoryVault();", "clearFloors();", "setAuth(null);", 'setEnding("pending");', "followSignOut();"].map((text) => follow.indexOf(text));
    expect(left).not.toContain(-1);
    expect(left).toEqual([...left].sort((a, b) => a - b));
    expect(main).toContain("if (!sharedLink) location.replace(`${location.pathname}?${SIGNED_OUT_PARAM}`);");
    expect(main).toContain("if (event.persisted) location.reload();");
    // After a sign-out the page keeps listening: another tab's sign-in, or a signed-in session found when it comes
    // back into view, reloads it as that account. Not while this page is signed in or its own sign-out is running.
    const after = main.slice(main.indexOf("const afterSignOut"), main.indexOf("if (checking) return"));
    expect(after).toContain("const afterSignOut = !signedIn && !exportOver && (signedOut || ending === \"failed\");");
    // It takes over from the fresh page's early listener, which would also hear the page's own next sign-in.
    expect(after).toContain("if (!afterSignOut) return;\n    // Taken over from the fresh page's early listener, which would also hear this page's own sign-in.\n    early.current?.close();\n    early.current = null;");
    expect(after).toContain("if (channel) channel.onmessage = (event) => { if (event.data) location.reload(); };");
    expect(after).toContain("if (pendingSignOutStep(signOutsPending(), res) === \"open\") location.reload();");
    expect(after).toContain("document.addEventListener(\"visibilitychange\", onVisible);");
  });
  it("answers a start-up session check that got no answer with Try again, never the sign-in page", () => {
    const check = main.slice(main.indexOf("openSession()\n      .then("), main.indexOf("}, [attempt]);"));
    // Only the session request's own failure counts: an error after it still falls to the sign-in page.
    // With no sign-out asked for, the key and the notes stay: only a 401 or a sign-out the person asked for wipes the key.
    expect(check).toContain("keepKey(keptAfter(ok, \"removed\")));\n        }\n        early.current?.close();\n        // A sign-out may still be open, and which session this is can't be told: keep the notes closed.\n        if (pending.length) return void setEnding(\"failed\");\n        // Any other failure (503, offline) keeps the key and shows no sign-in page, so nothing starts a sign-in.\n        setUnreachable(error instanceof APIRequestError && error.code === \"org_not_active\" ? \"paused\" : \"outage\");\n      })\n      .catch(() => setSessionUser(null))");
    // Sign-out and its finish (wipeKek), and a 401: never an outage, nor an address.
    expect((main.match(/forgetKeyring\(\)/g) ?? []).length).toBe(2);
    expect((main.match(/wipeKek\(mark\)/g) ?? []).length).toBe(2);
    expect(main.indexOf("if (unreachable) return <Unreachable")).toBeGreaterThan(main.indexOf("if (checking) return"));
    expect(main.indexOf("if (unreachable) return <Unreachable")).toBeLessThan(main.indexOf("if (auth?.passwordChangeRequired)"));
    // Try again re-runs the check in place: no reload, so nothing in memory is dropped.
    expect(main).toContain("onRetry={() => { setUnreachable(false); setChecking(true); setAttempt((n) => n + 1); }}");
    const screen = main.slice(main.indexOf("function Unreachable"), main.indexOf("function HostedSignIn"));
    expect(screen).not.toMatch(/location\.(reload|replace|assign)|forgetKeyring|beginKeyringSignIn|startSignIn/);
  });
  it("starts hosted sign-in by POST with a keyring_pk, never by the GET start route", () => {
    const hosted = main.slice(main.indexOf("function HostedSignIn"), main.indexOf("function Login("));
    expect(hosted).toContain("beginKeyringSignIn(");
    expect(hosted).not.toContain("startSignIn(");
    expect(keyring).toContain("ky.assertAuthorizeUrl(");
  });
  it("makes the first identity write with a bare fetch, so a refusal never opens the KySignOn confirmation", () => {
    expect(keyring).toContain("put: (body");
    expect(main).toContain("put: putKeyringIdentity");
  });
  it("offers no recovery code, reset or setup banner to a hosted member", () => {
    expect(main).toContain("useState(auth.hosted === true)");
    expect(main).toContain("auth.sso && !auth.hosted && identityState === \"create\"");
  });
});
