import { describe, expect, it } from "vitest";
import { brandLine, names, TRUST_TEXT, profile } from "./brand";

// The default (public) build is Ky; only KY_BRAND=krotri at build selects Krotri.
describe("Ky profile", () => {
  it("names the Ky products and the technology line", () => {
    expect(profile).toBe("ky");
    expect(names).toEqual({ notes: "KyNotes", account: "KyIdentity" });
    expect(TRUST_TEXT).toBe("In a browser, you trust this server to send you the right code each time you open the app. The phone apps are signed and don't load their code from the server.");
    expect(brandLine).toBe("Built on Ky Technologies.");
  });
});
