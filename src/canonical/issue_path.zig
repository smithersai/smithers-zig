//! Native analogue of the Effect SchemaIssue first-branch projection.
const std = @import("std");
const bounded_path = @import("../bounded_json/path.zig");
const unicode = @import("unicode.zig");

pub const Segment = bounded_path.Segment;

pub const Issue = union(enum) {
    leaf,
    pointer: struct { path: []const Segment, issue: *const Issue },
    filter: *const Issue,
    encoding: *const Issue,
    composite: []const *const Issue,
    any_of: []const *const Issue,
};

/// Follow the first branch for at most 64 wrappers and write its field path.
pub fn firstPath(writer: *std.Io.Writer, root: *const Issue) std.Io.Writer.Error!void {
    try writer.writeByte('$');
    var issue = root;
    for (0..64) |_| {
        issue = switch (issue.*) {
            .leaf => return,
            .pointer => |pointer| next: {
                for (pointer.path) |segment| try writeSegment(writer, segment);
                break :next pointer.issue;
            },
            .filter, .encoding => |nested| nested,
            .composite, .any_of => |issues| if (issues.len != 0) issues[0] else return,
        };
    }
}

pub fn writeSegment(writer: *std.Io.Writer, segment: Segment) std.Io.Writer.Error!void {
    if (segment == .key) {
        const encoding = unicode.kind(segment.key);
        if (encoding != .utf8) {
            try writer.writeByte('[');
            try unicode.writeString(writer, segment.key, encoding);
            try writer.writeByte(']');
            return;
        }
    }
    try bounded_path.write(writer, segment);
}
