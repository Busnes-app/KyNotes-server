import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
// These assertions name the hosted (Krotri) products; brand.test.ts covers the public Ky profile.
vi.mock("../ky-ui/brand.json", async () => ({ default: (await import("../ky-ui/brand-krotri.json")).default }));
import repoLicense from "../../../LICENSE.txt?raw";
import mitLicenseText from "../mit.txt?raw";
import { LicenseFooter, LicenseWindow } from "./LicenseFooter";

describe("license footer", () => {
  it("ships the repository's LICENSE.txt unchanged", () => {
    expect(mitLicenseText).toBe(repoLicense);
  });

  it("shows the copyright line that opens the About window", () => {
    const html = renderToStaticMarkup(<LicenseFooter signedIn={false} />);
    expect(html).toContain(`© ${new Date().getFullYear()} · MIT License`);
    expect(html).toContain('class="ky-license-link"');
    expect(html).toContain("<dialog");
  });

  it("names the app, the developer and the license, with the version badge only when known", () => {
    const withVersion = renderToStaticMarkup(<LicenseWindow version="0.5.0.2" onClose={() => undefined} />);
    expect(withVersion).toContain("Krotri Notes");
    expect(withVersion).toContain("v0.5.0.2");
    expect(withVersion).toContain("Built on Ky Technologies.");
    expect(withVersion).toContain("Licensed under the MIT License");
    expect(withVersion).toContain("Permission is hereby granted");
    expect(renderToStaticMarkup(<LicenseWindow version="" onClose={() => undefined} />)).not.toContain("ky-about-version");
  });
});
