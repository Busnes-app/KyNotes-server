import { readChoice, saveChoice, watchChoice } from './ky-ui/theme';
import { SYSTEM_THEME, applyThemeVariables, chooseTheme, findPair, findTheme, pairsForBrand, setServerDefaultTheme } from './ky-ui/themes';
import brandBuild from './ky-ui/brand-build.json' with { type: 'json' };
import { profile } from './brand';

export const THEME_STORAGE_KEY = "kynotes-theme";
// Busnes.app defaults; explicit choices are local to this browser. The saved value is `system`
// (Busnes following the OS), a pair ID (that pair following the OS) or a half ID (a fixed mode).
// Names and aliases earlier versions saved resolve to their half; removed ones fall back to the
// build profile's default theme. Heather is offered only in the Krotri build, Busnes only in Ky.
export const THEME_CHOICES = pairsForBrand(profile).map((pair) => ({
  pair,
  choices: [
    { mode: "system", label: "Match system", value: pair.id === "busnes-pair" ? SYSTEM_THEME.id : pair.id },
    { mode: "light", label: "Light", value: pair.light },
    { mode: "dark", label: "Dark", value: pair.dark },
  ],
}));
const prefersDark = () => window.matchMedia?.("(prefers-color-scheme: dark)").matches ?? false;

// ky-ui 0.17.0 replaced Ocean with Keystone and the Ky pair with Damson. A saved choice
// (ID, name or old alias) moves to its replacement once, so nobody lands on a missing theme.
export const RETIRED_THEMES: Readonly<Record<string, readonly string[]>> = {
  "keystone-light": ["white-cliffs", "White Cliffs", "Cliffs", "Ocean Light"],
  "keystone-dark": ["ocean", "Ocean", "Ocean Dark"],
  "keystone-pair": ["ocean-pair"],
  "damson-light": ["polished-ky", "Polished Ky", "Ky Light"],
  "damson-dark": ["patina-ky", "Patina Ky", "patina", "Patina Ky (base)", "Ky Dark"],
  "damson-pair": ["ky-pair"],
};
// The profile default (Ky: system, Krotri: Heather) applies until the user chooses; it is never saved.
setServerDefaultTheme(brandBuild.defaultTheme);
// A theme of the other brand counts as no choice: Heather in Ky, Busnes (which `system` follows) in Krotri.
const offered = (value: string | null) => {
  const theme = findPair(value) ?? findTheme(value);
  const brand = theme && ("brand" in theme ? theme.brand : "ky");
  return !brand || brand === profile;
};

/** The saved choice as a radio value (a retired one rewritten first), else the profile default. */
export function storedTheme(): string {
  const saved = readChoice(THEME_STORAGE_KEY);
  const replacement = saved === null ? undefined : Object.keys(RETIRED_THEMES).find((id) => RETIRED_THEMES[id].includes(saved));
  if (replacement) saveChoice(THEME_STORAGE_KEY, replacement);
  const value = replacement ?? saved;
  return chooseTheme(offered(value) ? value : null);
}

export function applyTheme(choice: string, persist = false) {
  const theme = findTheme(choice, prefersDark());
  if (!theme) return;
  const root = document.documentElement;
  if (applyThemeVariables(choice, root)) delete root.dataset.theme;
  else {
    const busnes = theme.id === "system" ? (prefersDark() ? "busnes-dark" : "busnes-light") : theme.id;
    root.dataset.theme = busnes;
    root.style.colorScheme = busnes === "busnes-dark" ? "dark" : "light";
  }
  if (persist) saveChoice(THEME_STORAGE_KEY, findPair(choice)?.id ?? theme.id);
}
export function applyStoredTheme() { applyTheme(storedTheme()); }

if (typeof window !== "undefined") watchChoice(THEME_STORAGE_KEY, applyStoredTheme);
