// Generate the locale-independent ECMAScript uppercase mapping from Unicode 17.
import { writeFileSync } from "node:fs"

const output = process.argv[2]
if (process.versions.unicode !== "17.0" || !output) {
  throw Error("Usage with a Unicode 17 Node.js runtime: node scripts/generate_unicode_upper.mjs OUTPUT_ZIG")
}

const offsets = []
const expansions = []
for (let point = 0; point <= 0x10ffff; point++) {
  if (point >= 0xd800 && point <= 0xdfff) continue
  const upper = Array.from(String.fromCodePoint(point).toUpperCase(), (scalar) => scalar.codePointAt(0))
  if (upper.length === 1 && point !== upper[0]) offsets.push([point, upper[0] - point])
  if (upper.length > 1) expansions.push([point, upper])
}

const hex = (n) => "0x" + n.toString(16)
const ranges = []
for (let i = 0; i < offsets.length;) {
  const [first, shift] = offsets[i++]
  let last = first
  let step = offsets[i]?.[0] - first
  if (step !== 1 && step !== 2) step = 1
  while (offsets[i]?.[0] === last + step && offsets[i][1] === shift) last = offsets[i++][0]
  ranges.push("    .{ .first = " + hex(first) + ", .last = " + hex(last) + ", .shift = " + shift + ", .step = " + step + " },")
}

const expanded = expansions.map(([point, scalars]) => {
  if (scalars.length > 3) throw Error("Uppercase expansion exceeded storage width")
  const parts = [...scalars, ...Array(3 - scalars.length).fill(0)].map(hex).join(", ")
  return "    .{ .point = " + hex(point) + ", .len = " + scalars.length + ", .parts = .{ " + parts + " } },"
})

writeFileSync(output, [
  "//! Unicode 17.0 default uppercase mappings generated from ECMAScript.",
  "//! See LICENSE-UNICODE and scripts/generate_unicode_upper.mjs.",
  "",
  "pub const Range = struct { first: u21, last: u21, shift: i32, step: u2 };",
  "pub const Expansion = struct { point: u21, len: u2, parts: [3]u21 };",
  "",
  "pub const ranges = [_]Range{",
  ...ranges,
  "};",
  "",
  "pub const expansions = [_]Expansion{",
  ...expanded,
  "};",
  "",
].join("\n"))
