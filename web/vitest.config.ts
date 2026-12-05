import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { defineConfig } from "vitest/config";
// The pinned ky-primitives module's frozen safety-number vectors (pins.test.ts), downloaded if
// needed. Without Go or the module only that test fails (null), not the whole suite.
function ktVectors(): string {
  try {
    const { Dir } = JSON.parse(execFileSync("go", ["mod", "download", "-json", "github.com/Busnes-app/ky-primitives"], { cwd: "..", encoding: "utf8" })) as { Dir: string };
    return readFileSync(`${Dir}/kt/testdata/safety-number.json`, "utf8");
  } catch {
    return "null";
  }
}
export default defineConfig({ define: { __KT_SAFETY_VECTORS__: ktVectors() }, test: { maxWorkers: 2, setupFiles: ["./pq-test-setup.mjs"], exclude: ["e2e/**", "node_modules/**"] } });
