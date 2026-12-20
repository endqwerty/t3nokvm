import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { resolveSecret } from "../src/security/secrets.js";

const dirs: string[] = [];
afterEach(() => {
  delete process.env["T3NOKVM_TEST_SECRET"];
  while (dirs.length) rmSync(dirs.pop()!, { recursive: true, force: true });
});

describe("Zero-exposure secret broker", () => {
  it("resolves env and file secrets cleanly", () => {
    process.env["T3NOKVM_TEST_SECRET"] = "env-pass-42";
    expect(
      resolveSecret({ source: "env", varName: "T3NOKVM_TEST_SECRET" }, "test"),
    ).toBe("env-pass-42");

    const dir = mkdtempSync(join(tmpdir(), "t3nokvm-sec-"));
    dirs.push(dir);
    const p = join(dir, "pw.txt");
    writeFileSync(p, "file-pass-99\r\n", { mode: 0o600 });
    expect(resolveSecret({ source: "file", path: p }, "test")).toBe("file-pass-99");
  });

  it("fails clearly when secret reference is missing", () => {
    expect(() => resolveSecret(undefined, "login password")).toThrow(/missing secret reference/i);
  });
});
