"""Generate compact Unicode compatibility mappings and search character ranges."""

from functools import cache
from pathlib import Path
import sys

from generate_unicode_nfc import VERSION, read


def generate(source, output):
    canonical = {}
    compatibility = {}
    intervals = []
    pending = None
    for line in read(source, "UnicodeData.txt"):
        fields = line.split(";")
        point = int(fields[0], 16)
        name, category, mapping = fields[1], fields[2], fields[5]
        if mapping:
            values = mapping.split()
            compat = values[0].startswith("<")
            sequence = tuple(int(value, 16) for value in (values[1:] if compat else values))
            compatibility[point] = sequence
            if not compat:
                canonical[point] = sequence

        if name.endswith(", First>"):
            pending = (point, category)
            continue
        start = point
        if name.endswith(", Last>"):
            if pending is None or pending[1] != category:
                raise ValueError("mismatched category range")
            start = pending[0]
            pending = None
        if category[0] in ("L", "N"):
            if intervals and intervals[-1][1] + 1 == start:
                intervals[-1] = (intervals[-1][0], point)
            else:
                intervals.append((start, point))

    @cache
    def expand(point, compat):
        if 0xAC00 <= point < 0xD7A4:
            delta = point - 0xAC00
            lead, rest = divmod(delta, 588)
            vowel, trail = divmod(rest, 28)
            initial = (0x1100 + lead, 0x1161 + vowel)
            return initial + (0x11A7 + trail,) if trail else initial
        mapping = (compatibility if compat else canonical).get(point)
        if mapping is None:
            return (point,)
        return tuple(part for member in mapping for part in expand(member, compat))

    points = []
    entries = []
    by_sequence = {}
    for point in sorted(compatibility):
        mapped = expand(point, True)
        if mapped == expand(point, False):
            continue
        offset = by_sequence.get(mapped)
        if offset is None:
            offset = len(points)
            points.extend(mapped)
            by_sequence[mapped] = offset
        if offset >= 1 << 16 or len(mapped) >= 1 << 5:
            raise ValueError("compatibility table exceeded field widths")
        entries.append((point, offset, len(mapped)))

    with output.open("w", encoding="utf-8", newline="\n") as zig:
        zig.write(
            f"//! Generated from the Unicode {VERSION} Character Database.\n"
            "//! Unicode data is covered by LICENSE-UNICODE.\n"
            "//! Source digests and generators are in scripts/generate_unicode_nfc.py and "
            "scripts/generate_unicode_search.py.\n\n"
            "pub const Mapping = struct { point: u21, offset: u16, len: u5 };\n"
            "pub const Range = struct { first: u21, last: u21 };\n\n"
            "pub const mappings = [_]Mapping{\n"
        )
        for point, offset, length in entries:
            zig.write(f"    .{{ .point = 0x{point:x}, .offset = {offset}, .len = {length} }},\n")
        zig.write("};\n\n// zig fmt: off\npub const points = [_]u21{\n")
        for start in range(0, len(points), 8):
            zig.write("    " + ", ".join(f"0x{point:x}" for point in points[start : start + 8]) + ",\n")
        zig.write("};\n// zig fmt: on\n\npub const letters_and_numbers = [_]Range{\n")
        for first, last in intervals:
            zig.write(f"    .{{ .first = 0x{first:x}, .last = 0x{last:x} }},\n")
        zig.write("};\n")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("usage: generate_unicode_search.py UCD_DIRECTORY OUTPUT_ZIG")
    generate(Path(sys.argv[1]), Path(sys.argv[2]))
