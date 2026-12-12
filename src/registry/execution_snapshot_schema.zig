//! JSON projection of compiled closure metadata from the pinned snapshot codec.
const std = @import("std");
const Json = std.json.Value;

pub fn validateCompiled(value: Json) error{InvalidSnapshotSchema}!void {
    if (value != .object) return error.InvalidSnapshotSchema;
    for (value.object.values()) |compiled| {
        if (compiled != .object) return error.InvalidSnapshotSchema;
        const source = compiled.object.get("source") orelse return error.InvalidSnapshotSchema;
        const links = compiled.object.get("links") orelse return error.InvalidSnapshotSchema;
        if (source != .string or links != .array) return error.InvalidSnapshotSchema;
        for (links.array.items) |link| {
            if (link != .object) return error.InvalidSnapshotSchema;
            const target = link.object.get("target") orelse return error.InvalidSnapshotSchema;
            if (target != .string or !codecNumber(link.object.get("start")) or !codecNumber(link.object.get("end")))
                return error.InvalidSnapshotSchema;
        }
    }
}

fn codecNumber(maybe: ?Json) bool {
    const value = maybe orelse return false;
    return switch (value) {
        .integer => true,
        .float => std.math.isFinite(value.float),
        .string => std.mem.eql(u8, value.string, "NaN") or std.mem.eql(u8, value.string, "Infinity") or
            std.mem.eql(u8, value.string, "-Infinity"),
        else => false,
    };
}
