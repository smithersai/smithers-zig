import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const [archive, version] = process.argv.slice(2);
const project = mkdtempSync(join(tmpdir(), "smithers-zig-npm-"));
const env = {
  ...process.env,
  NPM_CONFIG_CACHE: join(project, "cache"),
  NPM_CONFIG_USERCONFIG: join(project, "npmrc"),
  NPM_CONFIG_GLOBALCONFIG: join(project, "global-npmrc"),
  NPM_CONFIG_OFFLINE: "true",
  NODE_OPTIONS: "",
};
const notice = [
  "smthrs 1.0 is a migration notice, not a runtime.",
  "Smithers 1.0 ships as @smthrs/* packages. Install @smthrs/flows (authoring and engine)",
  "and @smthrs/cli (the `smthrs` command), then run `smthrs migrate` in a 0.x project.",
  "Migration guide: https://smithers.sh/migration/1.0",
].join("\n");

function run(executable, args, input) {
  const result = spawnSync(executable, args, {
    cwd: project,
    env,
    input,
    encoding: "utf8",
    timeout: 30_000,
  });
  if (result.error) throw result.error;
  return result;
}

function success(executable, args, input) {
  const result = run(executable, args, input);
  assert.equal(result.status, 0, result.stderr);
  return result.stdout;
}

try {
  writeFileSync(join(project, "package.json"), '{"name":"smthrs-local-test","version":"0.0.0","private":true}');
  const prefix = ["--offline", "--ignore-scripts", "--no-audit", "--no-fund"];
  success("npm", [...prefix, "install", "--no-package-lock", archive]);
  const expected = JSON.stringify(notice);
  success(process.execPath, ["--input-type=module", "-e", `
    import assert from "node:assert/strict";
    await assert.rejects(import("smthrs"), { name: "Error", message: ${expected} });
    await assert.rejects(import("smthrs/undeclared"), { code: "ERR_PACKAGE_PATH_NOT_EXPORTED" });
  `]);
  success(process.execPath, ["--input-type=commonjs", "-e", `
    const assert = require("node:assert/strict");
    assert.throws(() => require("smthrs"), { name: "Error", message: ${expected} });
    assert.throws(() => require("smthrs/undeclared"), (error) => {
      assert.equal(error.code, "ERR_PACKAGE_PATH_NOT_EXPORTED");
      assert.notEqual(error.message, ${expected});
      return true;
    });
  `]);
  const exec = [...prefix, "exec", "--yes", "--package", archive, "--"];
  assert.equal(success("npm", [...exec, "smthrs", "--version"]).trim(), version);
  assert.equal(success("npm", [...exec, "smithers", "--migration-notice"]), `${notice}\n`);
  assert.equal(success("npm", [...exec, "smthrs", "canonical"], '{"b":2,"a":1}\n').trim(), '{"a":1,"b":2}');
  assert.equal(
    success("npm", [...exec, "smthrs", "canonical"], '{"z":{"d":4,"c":3},"a":[{"f":6,"e":5}]}\n').trim(),
    '{"a":[{"e":5,"f":6}],"z":{"c":3,"d":4}}',
  );
  assert.equal(run("npm", [...exec, "smthrs", "unknown-test-command"]).status, 2);
  process.stdout.write("The packaged migration notice and both native CLI aliases passed.\n");
} finally {
  rmSync(project, { recursive: true, force: true });
}
