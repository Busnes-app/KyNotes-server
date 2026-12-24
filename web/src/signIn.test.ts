import { afterEach, describe, expect, it, vi } from "vitest";
import { signInFailed, signInFailure } from "./signIn";

afterEach(() => { vi.unstubAllGlobals(); });
const at = (search: string) => { vi.stubGlobal("location", { search }); };

describe("a sign-in that failed", () => {
  it("is known from the address, with or without a reason", () => {
    at("");
    expect(signInFailed()).toBe(false);
    for (const search of ["?sso_failed=1", "?sso_failed=admin_username_taken", "?sso_failed=anything"]) {
      at(search);
      expect(signInFailed()).toBe(true);
    }
  });

  it("explains the server's four reasons, and says nothing an address made up", () => {
    const texts = ["admin_role_on_everyday_account", "admin_username_taken", "admin_role_required", "admin_account_not_provisioned"].map((code) => {
      at(`?sso_failed=${code}`);
      return signInFailure("plain");
    });
    expect(new Set(texts).size).toBe(4);
    expect(texts).not.toContain("plain");
    expect(texts[0]).toContain("separate KyIdentity account for administration");
    for (const search of ["", "?sso_failed=1", "?sso_failed=Call%20this%20number", "?sso_failed=constructor"]) {
      at(search);
      expect(signInFailure("plain")).toBe("plain");
    }
  });
});
