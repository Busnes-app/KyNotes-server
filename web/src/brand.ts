// Display names and the brand line, from ky-ui's brand.json (brand-krotri.json when
// vite.config.ts selects Krotri). KyNotes stays the capsule identity (internal/config AppName)
// and the code name; the Krotri build never shows it.
import brand from './ky-ui/brand.json' with { type: 'json' };

/**
 * The build's profile: 'krotri' only when vite.config.ts selected it from KY_BRAND. Code run
 * outside Vite (vitest, Playwright helpers) has no define and reads the Ky JSON, so it is Ky.
 */
export const profile = typeof __KY_BRAND__ === "undefined" ? "ky" : __KY_BRAND__;

export const names = {
  notes: brand.products.kynotes.name,
  account: brand.products.kyidentity.name,
};

/** The About line. Self-hosted installs are built on Ky Technologies; see ky-ui README "Brand". */
export const brandLine = brand.strings.technologyLine;

/** Shown on every page of the Krotri build (`LegalFooter`), and on pages that handle keys in a hosted install, where the server also serves this page's code (keyring spec, "Launch keeps CSP, SRI, Integrity-Policy and the notice"). */
export const CODE_NOTICE = `Code not verified: you're trusting ${brand.suite}'s server for this page.`;
