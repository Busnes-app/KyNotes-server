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
    expect(main).toContain("    await forgetKeyring();\n    clearFloors();\n    setAuth(null);");
    expect(main).toContain("error instanceof APIRequestError && error.status === 401) return void forgetKeyring();");
  });
  it("signs out keys first, asks before leaving waiting changes, and never reports a sign-out the server did not finish", () => {
    const out = main.slice(main.indexOf("const signOut = async"), main.indexOf("const signOutHere"));
    const step = (text: string) => { const at = out.indexOf(text); expect(at, text).toBeGreaterThan(-1); return at; };
    // Ask (an unknown count still asks), mark the sign-out pending, tell the other tabs, then drop the key and the view, then the server.
    const order = ["signOutQuestion(owner ? await waitingChanges(owner) : 0)", "if (question && !confirm(question)) return;", "markSignOutPending(true);", 'account.current?.postMessage("");', "await forgetKeyring();", "setAuth(null);", "finishSignOut();"].map(step);
    expect(order).toEqual([...order].sort((a, b) => a - b));
    const finish = main.slice(main.indexOf("const finishSignOut"), main.indexOf("useEffect(() => {\n    applyStoredTheme();"));
    // Only the server's confirmation clears the pending mark and shows the signed-out screen; a failure says so.
    expect(finish).toContain(".then(endServerSession).then(() => {\n      markSignOutPending(false);\n      setEnding(null);\n      setSignedOut(true);\n    }, () => setEnding(\"failed\"));");
    // A reload while it is pending finishes it instead of opening the still-live session.
    const start = main.slice(main.indexOf("applyStoredTheme();"), main.indexOf("session()\n      .then("));
    expect(start).toContain("if (signOutPending()) {\n      void forgetKeyring();\n      setChecking(false);\n      finishSignOut();\n      return;\n    }");
    expect(main.indexOf("if (ending) return <SignOutUnfinished")).toBeLessThan(main.indexOf("if (auth?.passwordChangeRequired)"));
    // Every sign-out path goes through it; a deliberate sign-in clears the mark.
    expect(main).not.toMatch(/\.then\(logout\)|endServerSession\)\.then\(\(\) => forgetKeyring/);
    expect((main.match(/onLogout=\{signOutHere\}/g) ?? []).length).toBe(4);
    expect(main).toContain("onForgetDevice={() => void signOut(auth.user.id, () => clearDeviceKey(auth.username))}");
    expect(main).toContain("onLogin={(next) => { markSignOutPending(false); setAuth(next); }}");
    // Other tabs reload on the empty message and finish the sign-out there.
    expect(main).toContain("channel.onmessage = (event) => { if (event.data !== signedIn) location.reload(); };");
  });
  it("answers a start-up session check that got no answer with Try again, never the sign-in page", () => {
    const check = main.slice(main.indexOf("session()\n      .then("), main.indexOf("}, [attempt]);"));
    // Only the session request's own failure counts: an error after it still falls to the sign-in page.
    expect(check).toContain("return void forgetKeyring();\n        // Any other failure (503, offline) keeps the key and shows no sign-in page, so nothing starts a sign-in.\n        setUnreachable(true);\n      })\n      .catch(() => setSessionUser(null))");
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
