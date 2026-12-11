//! Bounds for JSON crossing an untrusted code-mode process boundary.
const std = @import("std");

pub const max_depth = 128;
pub const max_frame = 8 * 1024 * 1024;

pub const ParseError = std.mem.Allocator.Error || error{InvalidFrame};

/// Parses into memory owned by the passed arena. Duplicate keys are refused.
pub fn parse(arena: std.mem.Allocator, line: []const u8) ParseError!std.json.Value {
    if (line.len > max_frame) return error.InvalidFrame;
    var scanner = std.json.Scanner.initCompleteInput(arena, line);
    defer scanner.deinit();
    while (true) {
        const token = scanner.next() catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidFrame,
        };
        if (scanner.stackHeight() > max_depth) return error.InvalidFrame;
        if (token == .end_of_document) break;
        if (token == .number) {
            const value = std.fmt.parseFloat(f64, token.number) catch return error.InvalidFrame;
            if (!std.math.isFinite(value)) return error.InvalidFrame;
        }
    }
    return std.json.parseFromSliceLeaky(std.json.Value, arena, line, .{
        .allocate = .alloc_always,
    }) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidFrame,
    };
}

test "frames reject duplicate fields and over-deep containers" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    try std.testing.expectError(error.InvalidFrame, parse(arena.allocator(), "{\"a\":0,\"a\":1}"));
    try std.testing.expectError(error.InvalidFrame, parse(arena.allocator(), "[1e400]"));
    var deep: [2 * (max_depth + 1)]u8 = undefined;
    @memset(deep[0 .. max_depth + 1], '[');
    @memset(deep[max_depth + 1 ..], ']');
    try std.testing.expectError(error.InvalidFrame, parse(arena.allocator(), &deep));
}
