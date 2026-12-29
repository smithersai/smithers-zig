import assert from "node:assert/strict"
import { spawnSync } from "node:child_process"
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { test } from "node:test"
import { fileURLToPath } from "node:url"
import { snapshot } from "../scripts/export_target_manifest.mjs"

function declaration(packagePath, key, target) {
  return { label: `//${packagePath}:${key}`, packagePath, key, target }
}

const app = declaration("app", "test", { target: "Alias", featured: true, summary: "Run the app suite" })
const lib = declaration("", "compile", { target: "ZigBuild", featured: false })
const edge = { from: app.label, to: lib.label, kind: "gates" }

function project(rows, edges) {
  const index = {
    targets: () => rows,
    edges: selected => {
      assert.equal(selected, rows)
      return edges
    },
  }
  return snapshot(index, target => target, async target => target === app.target ? ["test"] : ["build"])
}

test("preserve effective kinds, sparse presentation fields and absolute classified edges", async () => {
  const result = await project([app, lib], [edge])
  assert.deepEqual(result, { version: 1, packages: [
    { path: "app", targets: [{
      name: "test", rule: "Alias", kinds: ["test"], summary: "Run the app suite", featured: true,
      dependencies: [{ pattern: "//:compile", kind: "gates" }]
    }] },
    { path: "", targets: [{ name: "compile", rule: "ZigBuild", kinds: ["build"] }] }
  ] })
})

test("reject incomplete or ambiguous snapshots", async () => {
  await assert.rejects(project([app, app], []), /duplicate label/)
  await assert.rejects(project([{ ...app, label: "//:other" }], []), /Invalid/)
  await assert.rejects(project([app], [edge]), /Unsupported edge/)
  await assert.rejects(project([lib], [edge]), /Unsupported edge/)
  await assert.rejects(project([app, lib], [{ ...edge, kind: "unknown" }]), /Unsupported edge/)
  const external = declaration("", "external", { target: "Repo.Target" })
  await assert.rejects(project([external], []), /External repository/)
})

test("help, usage and overwrite checks run before loading any workspace code", t => {
  const script = fileURLToPath(new URL("../scripts/export_target_manifest.mjs", import.meta.url))
  const cwd = mkdtempSync(join(tmpdir(), "target-export-"))
  t.after(() => rmSync(cwd, { recursive: true, force: true }))
  const run = (...args) => spawnSync(process.execPath, [script, ...args], { cwd, encoding: "utf8", timeout: 10_000 })
  const help = run("--help")
  assert.equal(help.status, 0)
  assert.match(help.stdout, /trusted/)
  for (const args of [[], ["one", "two"], ["--unknown"]]) {
    const invalid = run(...args)
    assert.equal(invalid.status, 1)
    assert.match(invalid.stderr, /Usage/)
  }
  const file = join(cwd, "output.json")
  writeFileSync(file, "keep")
  const exists = run(file)
  assert.equal(exists.status, 1)
  assert.match(exists.stderr, /already exists/)
  assert.equal(readFileSync(file, "utf8"), "keep")
})
