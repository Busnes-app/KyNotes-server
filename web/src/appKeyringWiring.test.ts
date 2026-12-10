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
  it("shows the code-not-verified notice on the locked screen and over the whole signed-in hosted shell", () => {
    const locked = main.slice(main.indexOf("function KeyringLocked"), main.indexOf("type PlainComment"));
    expect(locked).toContain("{CODE_NOTICE}");
    expect(main).toContain("{auth.hosted && <p className=\"conflict-banner\" role=\"note\">{CODE_NOTICE}</p>}");
    expect(main.indexOf("{auth.hosted && <p className=\"conflict-banner\" role=\"note\">{CODE_NOTICE}")).toBeLessThan(main.indexOf('<div className="notes-panes"'));
  });
  it("wipes the cached app key on sign-out and on a 401, never on a network error", () => {
    expect(main).toContain(".then(logout).finally(() => forgetKeyring())");
    expect(main).toContain("error instanceof APIRequestError && error.status === 401) void forgetKeyring()");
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
