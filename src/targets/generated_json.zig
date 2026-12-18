//! Decode bounded local projections as Node's UTF-8 file read and JSON.parse do.
const std = @import("std");
const canonical = @import("../canonical.zig");
const text = @import("../text_decode.zig");

pub const max_source_bytes = 16 * 1024 * 1024;

pub fn parse(allocator: std.mem.Allocator, bytes: []const u8) canonical.LegacyDocumentError!std.json.Parsed(std.json.Value) {
    if (bytes.len > max_source_bytes) return error.CanonicalDocumentTooLarge;
    var replaced: std.ArrayList(u8) = .empty;
    defer replaced.deinit(allocator);
    const document = try text.replaceInvalidText(allocator, &replaced, bytes);
    return canonical.parseLegacyDocument(allocator, document, .{
        .max_bytes = 3 * max_source_bytes,
        .max_depth = 128,
        .max_tokens = 1_048_576,
    });
}
