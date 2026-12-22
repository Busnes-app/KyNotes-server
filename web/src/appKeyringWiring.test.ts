import { describe, expect, it } from "vitest";

const sources = import.meta.glob<string>(["./main.tsx", "./appKeyring.ts"], { query: "?raw", import: "default", eager: true });
const main = sources["./main.tsx"];
const keyring = sources["./appKeyring.ts"];

// Source-level wiring checks, the repo's convention for what the browser harness does not reach (workspaceWiring.test.ts).
describe("hosted keyring wiring", () => {
  it("unlocks a hosted member before any workspace mounts, and locks every surface without a key", () => {
    expect(main.indexOf("res.sso && res.keyringScope")).toBeGreaterThan(-1);
    expect(main.indexOf("res.sso && res.keyringScope")).toBeLessThan(main.indexOf("if (res.sso) {"));
    expect(main).toContain("if (auth?.keyringLocked) return shown(<KeyringLocked");
    expect(main.indexOf("if (auth?.keyringLocked)")).toBeLessThan(main.indexOf("return shown(auth ? ("));
  });
  it("shows the code-not-verified notice boxed under the legal footer on the locked screen and the signed-in hosted shell", () => {
    const locked = main.slice(main.indexOf("function KeyringLocked"), main.indexOf("type PlainComment"));
    expect(locked).toContain("<AuthScreen tagline={`Unlock with your ${names.account}.`} notice>");
    expect(main).toContain("<AppFrame\n      notice={auth.hosted}");
    expect(main).not.toContain("{CODE_NOTICE}");
  });
  it("wipes the cached app key on sign-out and on a 401, never on a network error", () => {
    expect(main).toContain(".then(endServerSession).then(() => forgetKeyring())");
    expect(main).toContain("error instanceof APIRequestError && error.status === 401) return void forgetKeyring();");
  });
  it("keeps the key and the screen when the server did not end the session, and offers the same step again", () => {
    const app = main.slice(main.indexOf("const endSession ="), main.indexOf("function SignOutUnfinished"));
    expect(app).toContain("void step().then(done, () => setUnfinished(() => run));");
    expect(app).not.toMatch(/endSession\(\)\.finally|\.then\(logout\)/);
    for (const screen of ["<ChoosePassword", "<AdminConsole", "<KeyringLocked", "auth ? ("]) expect(app).toContain(`shown(${screen}`);
    expect(app).toContain("{unfinished && <SignOutUnfinished onRetry={unfinished} />}");
    expect((app.match(/ending\(/g) ?? []).length).toBe(4); // sign-out, forget device (twice), clear session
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
