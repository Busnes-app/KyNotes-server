import { afterEach, describe, expect, it, vi } from "vitest";
import { pairsForBrand } from "./ky-ui/themes";
import { RETIRED_THEMES, THEME_CHOICES, THEME_STORAGE_KEY, storedTheme } from "./theme";

const memory = new Map<string, string>();
Object.defineProperty(globalThis, "localStorage", { configurable: true, value: { getItem: (key: string) => memory.get(key) ?? null, setItem: (key: string, value: string) => void memory.set(key, value) } });
const saved = (value: string) => { memory.set(THEME_STORAGE_KEY, value); return storedTheme(); };

describe("theme", () => {
  afterEach(() => memory.clear());

  it("offers Match system, Light and Dark for every pair, with Busnes following the OS as system", () => {
    expect(THEME_CHOICES).toHaveLength(pairsForBrand("ky").length);
    expect(THEME_CHOICES[0].choices.map((choice) => choice.value)).toEqual(["system", "busnes-light", "busnes-dark"]);
    expect(THEME_CHOICES[2].choices[0].value).toBe("keystone-pair");
  });

  it("selects the half that a name saved by an earlier version names", () => {
    expect(saved("Busnes Light")).toBe("busnes-light");
    expect(saved("Ocean")).toBe("keystone-dark");
    expect(saved("Polished Ky")).toBe("damson-light");
  });

  it("keeps pair and half IDs, and falls back to Match system for removed palettes", () => {
    expect(saved("forest-pair")).toBe("forest-pair");
    expect(saved("nord")).toBe("nord");
    expect(saved("Coffee")).toBe("system");
    expect(saved("Sun")).toBe("system");
  });

  it("follows the system without a saved choice", () => {
    expect(storedTheme()).toBe("system");
  });

  it("moves every retired Ocean or Ky choice to its replacement once and saves it", () => {
    const cases: [string, string][] = [
      ["white-cliffs", "keystone-light"], ["White Cliffs", "keystone-light"], ["Cliffs", "keystone-light"], ["Ocean Light", "keystone-light"],
      ["ocean", "keystone-dark"], ["Ocean", "keystone-dark"], ["Ocean Dark", "keystone-dark"], ["ocean-pair", "keystone-pair"],
      ["polished-ky", "damson-light"], ["Polished Ky", "damson-light"], ["Ky Light", "damson-light"],
      ["patina-ky", "damson-dark"], ["Patina Ky", "damson-dark"], ["patina", "damson-dark"], ["Patina Ky (base)", "damson-dark"], ["Ky Dark", "damson-dark"],
      ["ky-pair", "damson-pair"],
    ];
    expect(cases.map(([old]) => old).sort()).toEqual(Object.values(RETIRED_THEMES).flat().sort());
    for (const [old, id] of cases) {
      expect(saved(old)).toBe(id);
      expect(memory.get(THEME_STORAGE_KEY)).toBe(id);
    }
  });

  it("never offers Heather in a Ky build, and a saved Heather counts as no choice", () => {
    expect(THEME_CHOICES.map(({ pair }) => pair.name)).toEqual(["Busnes", "Matter", "Keystone", "Forest", "Damson", "Nord"]);
    expect(saved("heather-pair")).toBe("system");
    expect(saved("heather-dark")).toBe("system");
    expect(memory.get(THEME_STORAGE_KEY)).toBe("heather-dark");
  });

  it("in a Krotri build offers Heather instead of Busnes and starts on it without saving", async () => {
    vi.resetModules();
    vi.doMock("./brand", async (original: () => Promise<object>) => ({ ...(await original()), profile: "krotri" }));
    vi.doMock("./ky-ui/brand-build.json", async () => ({ default: (await import("./ky-ui/brand-build-krotri.json")).default }));
    try {
      const krotri = await import("./theme");
      expect(krotri.THEME_CHOICES.map(({ pair }) => pair.name)).toEqual(["Heather", "Matter", "Keystone", "Forest", "Damson", "Nord"]);
      expect(krotri.THEME_CHOICES[0].choices.map((choice) => choice.value)).toEqual(["heather-pair", "heather-light", "heather-dark"]);
      expect(krotri.storedTheme()).toBe("heather-pair");
      expect(memory.size).toBe(0);
      // Busnes, which `system` follows, is the other brand here.
      for (const busnes of ["system", "busnes-pair", "busnes-dark"]) {
        memory.set(THEME_STORAGE_KEY, busnes);
        expect(krotri.storedTheme()).toBe("heather-pair");
      }
      memory.set(THEME_STORAGE_KEY, "forest-pair");
      expect(krotri.storedTheme()).toBe("forest-pair");
    } finally {
      vi.doUnmock("./brand");
      vi.doUnmock("./ky-ui/brand-build.json");
      vi.resetModules();
    }
  });
});
