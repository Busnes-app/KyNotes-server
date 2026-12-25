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
  it("shows the code-not-verified notice boxed under the legal footer on the locked screen and the signed-in hosted shell", () => {
    const locked = main.slice(main.indexOf("function KeyringLocked"), main.indexOf("type PlainComment"));
    expect(locked).toContain("<AuthScreen tagline={`Unlock with your ${names.account}.`} notice>");
    expect(main).toContain("<AppFrame\n      notice={auth.hosted}");
    expect(main).not.toContain("{CODE_NOTICE}");
  });
  it("wipes the cached app key on sign-out and on a 401, never on a network error", () => {
    // A stalled wipe holds the sign-out at most KEY_WIPE_MS; the fresh page wipes again.
    expect(main).toContain("    const wipe = Promise.all([forgetKeyring(), identityGone]);\n    closeMemoryVault();\n    await within(wipe, KEY_WIPE_MS);\n    clearFloors();\n    setAuth(null);");
    expect(main).toContain("error instanceof APIRequestError && error.status === 401) {\n          if (pending.length) {\n            for (const mark of pending) clearSignOutPending(mark);\n            setEnding(null);\n          }\n          if (pending.length || signedOutPage) setSignedOut(true);\n          // Also what finishes a sign-out's wipe that its page left running. On the page a sign-out\n          // loaded, a wipe that fails again is said: the key is still in this browser.\n          if (!pending.length && !signedOutPage) return void forgetKeyring();\n          return void removed(wipeKeyring).then((ok) => {\n            if (!ok) keepKey(keyKept()?.kind === \"identity\" ? keyKept() : { kind: \"hosted\" });\n            else if (keyKept()?.kind === \"hosted\") keepKey(null);\n          });\n        }");
  });
  it("keeps nothing of an export-only sign-in in a browser that held no key of the account", () => {
    const vault = main.slice(main.indexOf("async function openVaultFor("), main.indexOf("let hostedOpening"));
    expect(vault).toContain("if (exportOnly && !(await loadIdentityRecord(username, userID).catch(() => undefined))) {\n    openMemoryVault(username);\n    return true;");
    expect(main).toContain("const borrowed = await openVaultFor(res.user.username, res.user.id, res.exportOnly);\n          const keyringLocked = await openHostedKeyring(res.user.username, res.user.id, res.keyringScope, res.exportOnly, borrowed);");
    expect(main).toContain("unlockKek({ scope, csrf: csrfToken, restart: restartKeyringSignIn, persistKek: !borrowed })");
    expect(main.match(/[^y]openVault\(/g)).toHaveLength(1); // only there
  });
  it("signs out keys first, asks before leaving waiting changes, and never reports a sign-out the server did not finish", () => {
    const out = main.slice(main.indexOf("const signOut = async"), main.indexOf("const signOutHere"));
    const step = (text: string) => { const at = out.indexOf(text); expect(at, text).toBeGreaterThan(-1); return at; };
    // Ask (an unknown count still asks), mark the sign-out pending, tell the other tabs, then drop the key and the view, then the server.
    const order = ["await unsentHere(auth.user.id)", "signOutQuestion(owner ? await waitingChanges(owner) : 0, keyStays)", "if (question && !confirm(question)) return;", "const mark = pageSessionMark();", "leavePageSession();", "markSignOutPending(mark, pageSessionHardExpiry());", 'account.current?.postMessage("");', "await within(wipe, KEY_WIPE_MS);", "setAuth(null);", "finishSignOut(mark, wipe);"].map(step);
    expect(order).toEqual([...order].sort((a, b) => a - b));
    const finish = main.slice(main.indexOf("const finishSignOut"), main.indexOf("useEffect(() => {\n    applyStoredTheme();"));
    // Only the server's answer clears the flag, and only this sign-out's (a later sign-out's stays). A confirmation
    // loads a fresh page after the key wipe (leaveSignedOut), which checks the session before it says "You signed
    // out"; another sign-in the server kept reloads as that account; a failure says so. The push clean-up is capped.
    expect(finish).toContain("const finishSignOut = (mark: string, wipe = forgetKeyring(), flag = mark, again = false) => {");
    expect(finish).toContain("void within(dropPushSubscription(), PUSH_CLEANUP_MS).then(() => endServerSession(mark, again)).then((ended) => {\n      clearSignOutPending(mark);\n      // The browser now holds another sign-in, which the server kept: show that account, never \"You signed out\".\n      if (ended === \"changed\") return recheck();\n      clearSignOutPending(flag);\n      return leaveSignedOut(wipe, (url) => location.replace(url));\n    }, () => setEnding(\"failed\"));");
    expect(finish).not.toContain("setSignedOut(true)");
    expect(finish).toContain("const recheck = () => {\n    setEnding(null);\n    setSignedOut(false);\n    setChecking(true);\n    location.reload();\n  };");
    // A reload while it is pending finishes it, but only for the session it was set for (pendingSignOutStep, by the
    // server's mark, never the account): a later sign-in drops the flag and opens. A strange 200 or no answer keeps
    // the notes closed; Try again checks the session again before ending anything.
    const start = main.slice(main.indexOf("applyStoredTheme();"), main.indexOf("}, [attempt]);"));
    expect(start).toContain("openSession()\n      .then(async (res) => {\n        early.current?.close();\n        if (pending.length) {\n          const step = pendingSignOutStep(pending, res);\n          if (step === \"closed\") return void setEnding(\"failed\");\n          const finishing = step === \"finish\" ? (res.sessionMark as string) : \"\";\n          // Every other flag names a session this browser no longer holds.\n          for (const mark of pending) if (mark !== finishing) clearSignOutPending(mark);\n          if (finishing) return void finishSignOut(finishing);\n          setEnding(null);\n        }\n        if (!res.user?.username) return;");
    // The fresh page a sign-out loaded listens before its session check and says "You signed out" only on a 401;
    // a session it finds opens. Its address (anyone can send it) wipes nothing: only a 401 does, which also
    // finishes a wipe the sign-out's page left running, and a sign-in found meanwhile keeps its key.
    expect(start).toContain("early.current = signedOutPage && typeof BroadcastChannel !== \"undefined\" ? new BroadcastChannel(\"kynotes-account\") : null;\n    if (early.current) early.current.onmessage = (event) => { if (event.data) location.reload(); };");
    expect(start.indexOf("early.current = ")).toBeLessThan(start.indexOf("openSession()"));
    expect(main).toContain("const signedOutPage = new URLSearchParams(location.search).has(SIGNED_OUT_PARAM);");
    expect((start.match(/forgetKeyring\(\)/g) ?? []).length).toBe(1);
    expect(start).toContain("if (pending.length || signedOutPage) setSignedOut(true);\n          // Also what finishes a sign-out's wipe that its page left running. On the page a sign-out\n          // loaded, a wipe that fails again is said: the key is still in this browser.\n          if (!pending.length && !signedOutPage) return void forgetKeyring();\n          return void removed(wipeKeyring).then((ok) => {\n            if (!ok) keepKey(keyKept()?.kind === \"identity\" ? keyKept() : { kind: \"hosted\" });\n            else if (keyKept()?.kind === \"hosted\") keepKey(null);\n          });");
    // Only the start-up check names the page's session (a later read never does, api.test.ts).
    expect((main.match(/openSession\b/g) ?? []).length).toBe(2); // the import and the start-up check
    expect(start).toContain("if (pending.length) return void setEnding(\"failed\");\n        // Any other failure");
    expect(main).toContain("const retrySignOut = () => {\n    if (!signOutsPending().length) return finishSignOut(pageSessionMark(), undefined, undefined, true);\n    if (signOutsPending().includes(NO_MARK)) return finishSignOut(pageSessionMark(), undefined, \"\", true);\n    setChecking(true);\n    setAttempt((n) => n + 1);\n  };");
    expect(main).toContain("<SignOutUnfinished pending={ending === \"pending\"} onRetry={retrySignOut} />");
    expect(main.indexOf("if (ending) return <SignOutUnfinished")).toBeLessThan(main.indexOf("if (auth?.passwordChangeRequired)"));
    // Every sign-out path goes through it; a deliberate sign-in clears the mark.
    expect(main).not.toMatch(/\.then\(logout\)|endServerSession\)\.then\(\(\) => forgetKeyring/);
    expect((main.match(/onLogout=\{signOutHere\}/g) ?? []).length).toBe(4);
    expect(main).toContain("onForgetDevice={() => void signOut(auth.user.id, auth.username)}");
    expect(main).toContain("onForgetDevice={(username) => void signOut(sessionUser?.id, username)}");
    expect(main).toContain("onLogin={(next) => { clearSignOutPending(); keepKey(null); setAuth(next); }}");
    // Forget this device: the key goes first, before anything signs out, and only a removal that finished
    // signs out; a failed or blocked one (removed, KEY_WIPE_MS) is never swallowed.
    const forget = ["if (question && !confirm(question)) return;", "if (forget !== undefined) {\n      if (!(await removed(() => clearDeviceKey(forget)))) return void setStuck({ owner, username: forget });", "const mark = pageSessionMark();"].map(step);
    expect(forget).toEqual([...forget].sort((a, b) => a - b));
    expect(out).not.toContain(".catch(() => undefined)");
    expect(main.indexOf("if (stuck)")).toBeLessThan(main.indexOf("if (auth?.passwordChangeRequired)"));
    // Other tabs reload on the empty message and finish the sign-out there.
    expect(main).toContain("channel.onmessage = (event) => { if (event.data !== signedIn) location.reload(); };");
    // After a sign-out the page keeps listening: another tab's sign-in, or a signed-in session found when it comes
    // back into view, reloads it as that account. Not while this page is signed in or its own sign-out is running.
    const after = main.slice(main.indexOf("const afterSignOut"), main.indexOf("if (checking) return"));
    expect(after).toContain("const afterSignOut = !signedIn && (signedOut || ending === \"failed\");");
    // It takes over from the fresh page's early listener, which would also hear the page's own next sign-in.
    expect(after).toContain("if (!afterSignOut) return;\n    // Taken over from the fresh page's early listener, which would also hear this page's own sign-in.\n    early.current?.close();\n    early.current = null;");
    expect(after).toContain("if (channel) channel.onmessage = (event) => { if (event.data) location.reload(); };");
    expect(after).toContain("if (pendingSignOutStep(signOutsPending(), res) === \"open\") location.reload();");
    expect(after).toContain("document.addEventListener(\"visibilitychange\", onVisible);");
  });
  it("removes a hosted account's key at sign-out, unless only it opens what is left or this page could not get it", () => {
    const out = main.slice(main.indexOf("const signOut = async"), main.indexOf("const signOutHere"));
    expect(out).toContain("const hosted = auth?.hosted && forget === undefined && !asked;");
    expect(out).toContain("const keyStays: KeyStays = !hosted ? undefined\n      : auth.keyringLocked ? ((await within(loadIdentityRecord(auth.username, auth.user.id).then(Boolean), KEY_WIPE_MS)) ?? true ? \"locked\" : undefined)\n      : (await unsentHere(auth.user.id)) ? \"unsent\" : undefined;");
    // One that could not be removed is said on the signed-out page, which removes it on Try again.
    expect(out).toContain("const identityGone = hosted && !keyStays ? removed(() => clearIdentityKey(auth.username)).then((ok) => { if (!ok) keepKey({ kind: \"identity\", username: auth.username }); }) : undefined;");
    expect(main).toContain("kept.kind === \"identity\" ? () => Promise.all([clearIdentityKey(kept.username), wipeKeyring()]) : wipeKeyring");
    expect(main.match(/clearIdentityKey\(/g)).toHaveLength(2); // never when a sign-in only ends or runs out
  });
  it("answers a start-up session check that got no answer with Try again, never the sign-in page", () => {
    const check = main.slice(main.indexOf("openSession()\n      .then("), main.indexOf("}, [attempt]);"));
    // Only the session request's own failure counts: an error after it still falls to the sign-in page.
    // With no sign-out asked for, the key and the notes stay: only a 401 or a sign-out the person asked for wipes the key.
    expect(check).toContain("else if (keyKept()?.kind === \"hosted\") keepKey(null);\n          });\n        }\n        early.current?.close();\n        // A sign-out may still be open, and which session this is can't be told: keep the notes closed.\n        if (pending.length) return void setEnding(\"failed\");\n        // Any other failure (503, offline) keeps the key and shows no sign-in page, so nothing starts a sign-in.\n        setUnreachable(error instanceof APIRequestError && error.code === \"org_not_active\" ? \"paused\" : \"outage\");\n      })\n      .catch(() => setSessionUser(null))");
    // Sign-out, its finish and a 401: never an outage, nor an address.
    expect((main.match(/forgetKeyring\(\)/g) ?? []).length).toBe(3);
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
