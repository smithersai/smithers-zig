// Check how the npm launcher reports the native CLI's exit status.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { constants, tmpdir } from "node:os";
import { join } from "node:path";

const root = mkdtempSync(join(tmpdir(), "smthrs-launcher-"));
try {
  const launcher = join(root, "smthrs.mjs");
  const native = join(root, "bin", "smithers-zig");
  copyFileSync(process.argv[2], launcher);
  mkdirSync(join(root, "bin"));

  const run = (command) => {
    writeFileSync(native, `#!/bin/sh\n${command}\n`, { mode: 0o755 });
    const result = spawnSync(process.execPath, [launcher], { encoding: "utf8", timeout: 30_000 });
    assert.ifError(result.error);
    return { status: result.status, signal: result.signal };
  };

  for (const code of [0, 5]) {
    assert.deepEqual(run(`exit ${code}`), { status: code, signal: null });
  }
  for (const name of ["PIPE", "XFSZ"]) {
    assert.deepEqual(run(`kill -${name} $$`), { status: 128 + constants.signals[`SIG${name}`], signal: null });
  }
  assert.deepEqual(run("kill -TERM $$"), { status: null, signal: "SIGTERM" });
} finally {
  rmSync(root, { recursive: true, force: true });
}
