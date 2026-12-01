// Zentri.me display names and the brand line, from ky-ui's brand.json. KyNotes stays the
// capsule identity (internal/config AppName) and the code name; it is never shown.
import brand from './ky-ui/brand.json' with { type: 'json' };

export const names = {
  notes: brand.products.kynotes.name,
  account: brand.products.kyidentity.name,
};

/** The About line. Self-hosted installs are built on Ky Technologies; see ky-ui README "Brand". */
export const brandLine = brand.strings.technologyLine;
