import { describe, expect, it } from "vitest";
import { brandLine, CODE_NOTICE, names, profile } from "./brand";

// The default (public) build is Ky; only KY_BRAND=krotri at build selects Krotri.
describe("Ky profile", () => {
  it("names the Ky products and the technology line", () => {
    expect(profile).toBe("ky");
    expect(names).toEqual({ notes: "KyNotes", account: "KyIdentity" });
    expect(CODE_NOTICE).toBe("Code not verified: you're trusting Ky's server for this page.");
    expect(brandLine).toBe("Built on Ky Technologies.");
  });
});
