"""Generate Unicode 16.0.0 NFC tables from a local copy of the Unicode Character Database."""

from functools import cache
from hashlib import sha256
from pathlib import Path
import sys

VERSION = "16.0.0"
SOURCES = {
    "UnicodeData.txt": "ff58e5823bd095166564a006e47d111130813dcf8bf234ef79fa51a870edb48f",
    "DerivedNormalizationProps.txt": "4d4c03892dea9146d674b686e495df2d55a28d071ac474041d73518f887abddc",
}


def read(source, name):
    contents = (source / name).read_bytes()
    if sha256(contents).hexdigest() != SOURCES[name]:
        raise ValueError(f"{name} does not match pinned Unicode {VERSION}")
    return contents.decode("utf-8").splitlines()


def generate(source, output):
    mappings = {}
    classes = {}
    for line in read(source, "UnicodeData.txt"):
        fields = line.split(";")
        codepoint = int(fields[0], 16)
        combining_class = int(fields[3])
        if combining_class:
            classes[codepoint] = combining_class
        mapping = fields[5]
        if mapping and not mapping.startswith("<"):
            mappings[codepoint] = tuple(int(point, 16) for point in mapping.split())

    exclusions = set()
    for line in read(source, "DerivedNormalizationProps.txt"):
        record = line.split("#", 1)[0].strip()
        if not record:
            continue
        codepoints, property_name, *_ = map(str.strip, record.split(";"))
        if property_name != "Full_Composition_Exclusion":
            continue
        limits = [int(point, 16) for point in codepoints.split("..")]
        exclusions.update(range(limits[0], limits[-1] + 1))

    @cache
    def decompose(point):
        if point not in mappings:
            return (point,)
        return tuple(child for item in mappings[point] for child in decompose(item))

    pairs = {
        (mapping[0] << 21) | mapping[1]: point
        for point, mapping in mappings.items()
        if point not in exclusions and len(mapping) == 2
    }
    with output.open("w", encoding="utf-8", newline="\n") as zig:
        zig.write(f"""//! Generated from the Unicode {VERSION} Character Database.
 //! Unicode data is covered by LICENSE-UNICODE in the repository root.
 //! Generator and source digests are in scripts/generate_unicode_nfc.py.
 
 pub const Decomposition = struct {{ point: u21, len: u3, parts: [4]u21 }};
 pub const Class = struct {{ point: u21, value: u8 }};
 pub const Composition = struct {{ pair: u42, point: u21 }};
 
 pub const decompositions = [_]Decomposition{{
""".replace("\n ", "\n"))
        for point in sorted(mappings):
            values = decompose(point)
            if len(values) > 4:
                raise ValueError("canonical decomposition exceeded storage width")
            parts = ", ".join(f"0x{item:x}" for item in (*values, *(0 for _ in range(4 - len(values)))))
            zig.write(f"    .{{ .point = 0x{point:x}, .len = {len(values)}, .parts = .{{ {parts} }} }},\n")
        zig.write("};\n\npub const classes = [_]Class{\n")
        for point, value in sorted(classes.items()):
            zig.write(f"    .{{ .point = 0x{point:x}, .value = {value} }},\n")
        zig.write("};\n\npub const compositions = [_]Composition{\n")
        for pair, point in sorted(pairs.items()):
            zig.write(f"    .{{ .pair = 0x{pair:x}, .point = 0x{point:x} }},\n")
        zig.write("};\n")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("usage: generate_unicode_nfc.py UCD_DIRECTORY OUTPUT_ZIG")
    generate(Path(sys.argv[1]), Path(sys.argv[2]))
