"""Generate the URL parser's tables from pinned Unicode 16.0.0 files."""

from hashlib import sha256
import json
from pathlib import Path
import re
import sys

VERSION = "16.0.0"
SOURCES = {
    "IdnaMappingTable.txt": "6db2ef4ed35f3b3de74ebc2e00404a9607f76d499f576b8d4043cf14f1ed175c",
    "DerivedBidiClass.txt": "71ed943a49c58568d8d92e80ecc2ba2f06e62aee9c8ebb0e6e8bd2c3ed8b180e",
    "DerivedGeneralCategory.txt": "7676ab755a41ef82108460238569e60ad65c191ddafe61b36c6765ec1353f293",
    "DerivedJoiningType.txt": "6bd08b97da66b70ccfdab105a352de2984e02625239ec5695422c99b33d854f0",
    "IdnaTestV2.txt": "ffcf59f6e97d765caa5ac8315e9511ba3b42955a554cbc431e4c016f20d25ca9",
}


def read(directory, filename):
    contents = (directory / filename).read_bytes()
    if sha256(contents).hexdigest() != SOURCES[filename]:
        raise ValueError(f"{filename} differs from Unicode {VERSION}")
    return contents.decode().splitlines()


def records(directory, filename):
    for line in read(directory, filename):
        raw = line.partition("#")[0].strip()
        if raw:
            interval, *fields = (field.strip() for field in raw.split(";"))
            endpoints = [int(point, 16) for point in interval.split("..")]
            yield endpoints[0], endpoints[-1], fields


def merge(records):
    result = []
    for first, last, value in sorted(records):
        if result and first <= result[-1][1]:
            raise ValueError("Overlapping Unicode ranges")
        if result and first == result[-1][1] + 1 and value == result[-1][2]:
            result[-1] = result[-1][0], last, value
        else:
            result.append((first, last, value))
    return result


def mappings(directory):
    states = {"valid": "valid", "deviation": "valid", "ignored": "ignored", "disallowed": "disallowed", "mapped": "mapped"}
    result = []
    for first, last, fields in records(directory, "IdnaMappingTable.txt"):
        state = states[fields[0]]
        expansion = tuple(int(point, 16) for point in fields[1].split()) if state == "mapped" else ()
        result.append((first, last, (state, expansion)))
    ranges = merge(result)
    previous = -1
    for first, last, _ in ranges:
        if first != previous + 1:
            raise ValueError("Incomplete IDNA mapping table")
        previous = last
    if previous != 0x10FFFF:
        raise ValueError("Incomplete IDNA mapping table")
    return ranges


def emit(directory, output):
    rows = mappings(directory)
    start_by_expansion = {(): 0}
    points = []
    with output.open("w", encoding="utf-8", newline="\n") as zig:
        zig.write(f"""//! Generated from Unicode {VERSION} UTS #46 and UCD data.
//! Unicode data is covered by LICENSE-UNICODE. See scripts/generate_url_idna.py.

pub const version = "{VERSION}";
pub const Status = enum(u8) {{ valid, ignored, disallowed, mapped }};
pub const Map = packed struct(u64) {{ first: u21, offset: u16, len: u8, status: Status, reserved: u11 }};
pub const Bidi = enum {{ l, r, al, en, an, es, cs, et, on, bn, nsm, other }};
pub const Join = enum {{ l, r, d, t, other }};
pub const Interval = struct {{ first: u21, last: u21 }};
pub const BidiRange = struct {{ first: u21, last: u21, value: Bidi }};
pub const JoinRange = struct {{ first: u21, last: u21, value: Join }};

pub const mapping = [_]u64{{
""")
        encoded = []
        states = {"valid": 0, "ignored": 1, "disallowed": 2, "mapped": 3}
        for first, _, (status, expansion) in rows:
            if expansion not in start_by_expansion:
                start_by_expansion[expansion] = len(points)
                points.extend(expansion)
            offset = start_by_expansion[expansion]
            if offset >= 1 << 16 or len(expansion) >= 1 << 8:
                raise ValueError("IDNA table entry exceeded its storage width")
            encoded.append(first | offset << 21 | len(expansion) << 37 | states[status] << 45)
        for offset in range(0, len(encoded), 8):
            zig.write("    " + ", ".join(f"0x{row:014x}" for row in encoded[offset:offset + 8]) + ",\n")
        zig.write("};\n\npub const mapped = [_]u21{\n")
        for offset in range(0, len(points), 12):
            zig.write("    " + ", ".join(f"0x{point:x}" for point in points[offset:offset + 12]) + ",\n")
        zig.write("};\n\npub const marks = [_]Interval{\n")
        for first, last, _ in merge((first, last, None) for first, last, fields in records(directory, "DerivedGeneralCategory.txt") if fields[0].startswith("M")):
            zig.write(f"    .{{ .first = 0x{first:x}, .last = 0x{last:x} }},\n")
        zig.write("};\n\npub const bidi = [_]BidiRange{\n")
        bidi_classes = {"R", "AL", "EN", "AN", "ES", "CS", "ET", "ON", "BN", "NSM"}
        bidi_rows = ((first, last, fields[0].lower() if fields[0] in bidi_classes else "other")
                     for first, last, fields in records(directory, "DerivedBidiClass.txt") if fields[0] != "L")
        for first, last, value in merge(bidi_rows):
            zig.write(f"    .{{ .first = 0x{first:x}, .last = 0x{last:x}, .value = .{value} }},\n")
        zig.write("};\n\npub const joining = [_]JoinRange{\n")
        join_rows = ((first, last, fields[0].lower()) for first, last, fields in records(directory, "DerivedJoiningType.txt") if fields[0] in {"L", "R", "D", "T"})
        for first, last, value in merge(join_rows):
            zig.write(f"    .{{ .first = 0x{first:x}, .last = 0x{last:x}, .value = .{value} }},\n")
        zig.write("};\n")


def vector_text(raw):
    if raw == '""':
        return ""
    return re.sub(r"\\u([0-9a-fA-F]{4})|\\x\{([0-9a-fA-F]+)\}",
                  lambda match: chr(int(match.group(1) or match.group(2), 16)), raw)


def emit_vectors(directory, output):
    # Unicode 16 status codes for the three disabled Web URL profile checks.
    ignored = {"A4_1", "A4_2", "V2", "V3", "U1"}
    with output.open("w", encoding="utf-8", newline="\n") as fixture:
        for line in read(directory, "IdnaTestV2.txt"):
            body = line.partition("#")[0].strip()
            if not body:
                continue
            raw, unicode, unicode_status, ascii_value, ascii_status, *_ = (field.strip() for field in body.split(";"))
            original = vector_text(raw)
            if any(0xD800 <= ord(point) <= 0xDFFF for point in original):
                continue
            status = set((ascii_status or unicode_status).strip("[]").replace(" ", "").split(",")) - {""}
            expected = None if status - ignored else vector_text(ascii_value or unicode or raw)
            fixture.write(json.dumps([original, expected], ensure_ascii=False, separators=(",", ":")) + "\n")


if __name__ == "__main__":
    if len(sys.argv) != 4:
        raise SystemExit("usage: generate_url_idna.py UNICODE_DIRECTORY OUTPUT_ZIG OUTPUT_VECTORS")
    emit(Path(sys.argv[1]), Path(sys.argv[2]))
    emit_vectors(Path(sys.argv[1]), Path(sys.argv[3]))
