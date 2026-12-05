import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { defineConfig } from "vitest/config";
// The pinned ky-primitives module's frozen safety-number vectors (pins.test.ts).
const shared = execFileSync("go", ["list", "-m", "-f", "{{.Dir}}", "github.com/Busnes-app/ky-primitives"], { cwd: "..", encoding: "utf8" }).trim();
const ktVectors = readFileSync(`${shared}/kt/testdata/safety-number.json`, "utf8");
export default defineConfig({ define: { __KT_SAFETY_VECTORS__: ktVectors }, test: { maxWorkers: 2, setupFiles: ["./pq-test-setup.mjs"], exclude: ["e2e/**", "node_modules/**"] } });
