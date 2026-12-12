// Emit scorer match tables using Node's Unicode 17.0 properties and the UCD CaseFolding file.
import { readFileSync } from "node:fs"
import { createHash } from "node:crypto"
if (process.versions.unicode !== "17.0") throw new Error("Expected Node.js with Unicode 17.0")
const folding = readFileSync(process.argv[2], "utf8")
// https://www.unicode.org/Public/17.0.0/ucd/CaseFolding.txt
const digest = createHash("sha256").update(folding).digest("hex")
if (digest !== "ff8d8fefbf123574205085d6714c36149eb946d717a0c585c27f0f4ef58c4183") {
  throw new Error("Expected the pinned Unicode 17.0 CaseFolding file")
}
const prior = readFileSync(new URL("../src/unicode_nfc/search_ucd.zig", import.meta.url), "utf8")
const before = new Uint8Array(0x110000)
for (const row of prior.split("pub const letters_and_numbers = ")[1].split("};")[0].matchAll(/first = (0x\w+), .last = (0x\w+)/g)) {
  before.fill(1, Number(row[1]), Number(row[2]) + 1)
}
const groups = [
  ["leading", /[\p{P}\p{S}\p{Extended_Pictographic}\u200d\ufe0f]/u, null],
  ["letter_additions", /[\p{L}\p{N}]/u, 0],
  ["letter_removals", /[^\p{L}\p{N}]/u, 1]
]
const lines = [
  "//! Unicode 17.0 matching data for scorer text checks.",
  "//! Regenerate with scripts/generate_checks_unicode.mjs and the pinned CaseFolding.txt.",
  "//! Unicode data is covered by LICENSE-UNICODE.",
  "",
  "pub const Range = struct { first: u21, last: u21 };",
  "pub const Delta = struct { first: u21, last: u21, shift: i32, step: u2 };",
]
const hex = point => "0x" + point.toString(16)
for (const [name, regex, mode] of groups) {
  const rows = []
  let first
  let last
  for (let point = 0; point <= 0x110000; point++) {
    if (point < 0x110000 && (mode === null || before[point] === mode) && regex.test(String.fromCodePoint(point))) {
      first ??= point
      last = point
    } else if (first !== undefined) {
      rows.push("    .{ .first = " + hex(first) + ", .last = " + hex(last) + " },")
      first = undefined
    }
  }
  const declaration = "pub const " + name + " = [_]Range{"
  if (rows.length === 0) lines.push("", declaration + "};")
  else lines.push("", declaration, ...rows, "};")
}
const mappings = [...folding.matchAll(/^([\dA-F]+); [CS]; ([\dA-F]+);/gm)]
  .map(([, source, target]) => [parseInt(source, 16), parseInt(target, 16) - parseInt(source, 16)])
lines.push("", "pub const folds = [_]Delta{")
for (let index = 0; index < mappings.length;) {
  const [first, shift] = mappings[index++]
  const next = mappings[index]
  const step = next && next[1] === shift && next[0] - first === 2 ? 2 : 1
  let last = first
  while (index < mappings.length && mappings[index][0] === last + step && mappings[index][1] === shift) {
    last = mappings[index++][0]
  }
  lines.push("    .{ .first = " + hex(first) + ", .last = " + hex(last) + ", .shift = " + shift + ", .step = " + step + " },")
}
lines.push("};", "")
process.stdout.write(lines.join("\n"))
