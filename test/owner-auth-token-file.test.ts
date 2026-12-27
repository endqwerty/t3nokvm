import { chmodSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { verifyOwnerCliAuthorization } from "../src/cli.js";

const dirs: string[] = [];
function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "t3nokvm-owner-token-"));
  dirs.push(dir);
  return dir;
}
afterEach(() => {
  while (dirs.length) rmSync(dirs.pop()!, { recursive: true, force: true });
});

const TOKEN = "a".repeat(64);

function authorizeWithFile(ownerAuthTokenFile: string): () => void {
  return () =>
    verifyOwnerCliAuthorization({
      action: "grant",
      stdinIsTTY: false,
      stdoutIsTTY: false,
      env: { T3NOKVM_OWNER_AUTH_TOKEN: TOKEN },
      ownerAuthTokenFile,
      platform: "linux",
      reason: "test",
    });
}

describe.skipIf(process.platform === "win32")("owner auth token file", () => {
  it("accepts an owner-only regular file", () => {
    const file = join(makeTempDir(), "owner-auth.token");
    writeFileSync(file, `${TOKEN}\n`, { mode: 0o400 });
    expect(authorizeWithFile(file)).not.toThrow();
  });

  it("fails closed when the token file is group or world readable", () => {
    const file = join(makeTempDir(), "owner-auth.token");
    writeFileSync(file, `${TOKEN}\n`);
    chmodSync(file, 0o644);
    expect(authorizeWithFile(file)).toThrow(/non-interactive/);
    chmodSync(file, 0o640);
    expect(authorizeWithFile(file)).toThrow(/non-interactive/);
  });

  it("fails closed when the token file is a symlink, even to an owner-only file", () => {
    const dir = makeTempDir();
    const real = join(dir, "real.token");
    writeFileSync(real, `${TOKEN}\n`, { mode: 0o600 });
    const link = join(dir, "owner-auth.token");
    symlinkSync(real, link);
    expect(authorizeWithFile(link)).toThrow(/non-interactive/);
  });
});
