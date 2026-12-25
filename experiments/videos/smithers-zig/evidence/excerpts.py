#!/usr/bin/env python3
"""Rebuild excerpts.json from a checkout of the pinned commit: excerpts.py SOURCE_DIR"""
import json, pathlib, sys

SHA = "13f59ceaa09bf93155c110406efd59b457b342ad"
WANT = {
    "host": ("src/gateway.zig", 158, 159),
    "origin": ("src/gateway.zig", 165, 165),
    "frame": ("src/gateway.zig", 228, 228),
    "unary": ("src/control.zig", 183, 183),
    "list": ("src/control.zig", 349, 351),
    "order": ("src/control/sql_catalog.zig", 88, 88),
    "plus_one": ("src/control/sql_catalog.zig", 101, 101),
    "has_more": ("src/control/sql_catalog.zig", 105, 108),
    "loop": ("src/control/read.zig", 117, 117),
    "observe": ("src/control/read.zig", 123, 123),
    "get": ("src/control/read.zig", 152, 152),
    "load": ("src/engine_store_sql.zig", 104, 104),
}


def build(source):
    out = {}
    for name, (path, first, last) in WANT.items():
        lines = (pathlib.Path(source) / path).read_text().split("\n")[first - 1:last]
        out[name] = {"path": path, "first": first, "lines": lines}
    return {"sha": SHA, "excerpts": out}


if __name__ == "__main__":
    text = json.dumps(build(sys.argv[1]), indent=1) + "\n"
    (pathlib.Path(__file__).resolve().parent / "excerpts.json").write_text(text)
