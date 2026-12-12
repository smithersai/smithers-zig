//! Shared normalization for native keyword scoring and lexical embeddings.
const std = @import("std");
const lowercase = @import("../targets/unicode_lower.zig");
const unicode = @import("../unicode_nfc.zig");
const model = @import("model.zig");

pub fn normalized(allocator: std.mem.Allocator, input: []const u8) model.Error![]u8 {
    const compatible = unicode.normalizeCompatibility(allocator, input) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidText => return error.InvalidArgument,
    };
    defer allocator.free(compatible);
    return lowercase.lower(allocator, compatible);
}
