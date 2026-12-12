//! Detached opening memory rows and their exact escaped context block.
const std = @import("std");
const crypto = @import("../crypto.zig");
const model = @import("model.zig");

const Allocator = std.mem.Allocator;
const Error = model.Error;
const opening = "<flows_memory_context>";
const closing = "</flows_memory_context>";
pub const shell_bytes = opening.len + closing.len + 2;
pub const default_max_bytes = 16 * 1024;

pub const Identity = struct { lineage_id: []const u8, iteration: u64 };
pub const Row = struct {
    origin: enum { primer, recall },
    bank: []const u8,
    key: []const u8,
    text: []const u8,
};
pub const Snapshot = model.Owned([]const Row);
pub const Declaration = struct {
    snapshot: Snapshot,
    digest: [64]u8,

    pub fn deinit(declaration: *Declaration) void {
        declaration.snapshot.deinit();
    }
};

pub fn declare(allocator: Allocator, digest: crypto.Digest, rows: []const Row) Error!Declaration {
    var detached = try clone(allocator, rows);
    errdefer detached.deinit();
    const rendered = try render(allocator, rows);
    defer allocator.free(rendered);
    const hash = digest.digestText(rendered) catch return error.Store;
    return .{ .snapshot = detached, .digest = hash };
}

pub fn clone(allocator: Allocator, rows: []const Row) Error!Snapshot {
    const arena = try model.newArena(allocator);
    errdefer model.release(arena);
    const scratch = arena.allocator();
    const output = try scratch.alloc(Row, rows.len);
    for (rows, output) |source, *target| target.* = try cloneRow(scratch, source);
    return .{ .arena = arena, .value = output };
}

pub fn cloneRow(allocator: Allocator, row: Row) Error!Row {
    const bank = try allocator.dupe(u8, row.bank);
    errdefer allocator.free(bank);
    const key = try allocator.dupe(u8, row.key);
    errdefer allocator.free(key);
    return .{
        .origin = row.origin,
        .bank = bank,
        .key = key,
        .text = try allocator.dupe(u8, row.text),
    };
}

pub fn render(allocator: Allocator, rows: []const Row) Error![]u8 {
    if (rows.len == 0) return allocator.alloc(u8, 0);
    var output: std.Io.Writer.Allocating = .init(allocator);
    defer output.deinit();
    output.writer.writeAll(opening ++ "\n") catch return error.OutOfMemory;
    for (rows) |row| {
        try writeLabel(&output.writer, row);
        try writeEscaped(&output.writer, row.text, .text);
        output.writer.writeByte('\n') catch return error.OutOfMemory;
    }
    output.writer.writeAll(closing) catch return error.OutOfMemory;
    return output.toOwnedSlice();
}

pub fn bounded(allocator: Allocator, rows: []const Row, max_bytes: usize) Error!Snapshot {
    var builder = try Builder.init(allocator, max_bytes);
    defer builder.deinit();
    for (rows) |row| {
        if (!try builder.offer(row)) break;
    }
    return builder.finish();
}

pub const Builder = struct {
    arena: ?*std.heap.ArenaAllocator,
    rows: std.ArrayList(Row) = .empty,
    available: usize,
    full: bool,

    pub fn init(allocator: Allocator, max_bytes: usize) Allocator.Error!Builder {
        return .{ .arena = try model.newArena(allocator), .available = max_bytes -| shell_bytes, .full = max_bytes < shell_bytes };
    }

    pub fn deinit(builder: *Builder) void {
        if (builder.arena) |arena| model.release(arena);
        builder.* = undefined;
    }

    /// Returns false when no subsequent row can be admitted.
    pub fn offer(builder: *Builder, row: Row) Error!bool {
        if (builder.full) return false;
        const arena = builder.arena orelse return error.Store;
        const extra = std.math.add(usize, try labelBytes(row), @intFromBool(builder.rows.items.len != 0)) catch return error.InvalidArgument;
        if (extra > builder.available) {
            builder.full = true;
            return false;
        }
        const fitted = try escapedHead(row.text, builder.available - extra, .text);
        if (fitted.end == 0 and row.text.len != 0) {
            builder.full = true;
            return false;
        }
        var clipped = row;
        clipped.text = row.text[0..fitted.end];
        const scratch = arena.allocator();
        try builder.rows.append(scratch, try cloneRow(scratch, clipped));
        builder.available -= extra + fitted.bytes;
        builder.full = fitted.end != row.text.len;
        return !builder.full;
    }

    pub fn finish(builder: *Builder) Error!Snapshot {
        const arena = builder.arena orelse return error.Store;
        builder.arena = null;
        return .{ .arena = arena, .value = builder.rows.items };
    }
};

pub fn labelBytes(row: Row) Error!usize {
    const bank = try escapedHead(row.bank, std.math.maxInt(usize), .label);
    return switch (row.origin) {
        .primer => std.math.add(usize, "[primer:] ".len, bank.bytes) catch error.InvalidArgument,
        .recall => size: {
            const key = try escapedHead(row.key, std.math.maxInt(usize), .label);
            const labels = std.math.add(usize, bank.bytes, key.bytes) catch return error.InvalidArgument;
            break :size std.math.add(usize, "[/] ".len, labels) catch error.InvalidArgument;
        },
    };
}

fn writeLabel(writer: *std.Io.Writer, row: Row) Error!void {
    switch (row.origin) {
        .primer => {
            writer.writeAll("[primer:") catch return error.OutOfMemory;
            try writeEscaped(writer, row.bank, .label);
        },
        .recall => {
            writer.writeByte('[') catch return error.OutOfMemory;
            try writeEscaped(writer, row.bank, .label);
            writer.writeByte('/') catch return error.OutOfMemory;
            try writeEscaped(writer, row.key, .label);
        },
    }
    writer.writeAll("] ") catch return error.OutOfMemory;
}

const Escape = enum { text, label };

fn needsEscape(point: u21, kind: Escape) bool {
    return switch (point) {
        '\\', '<', '[', '\r', '\n', 0x0085, 0x2028, 0x2029 => true,
        ']', ':', '/' => kind == .label,
        else => false,
    };
}

fn writeEscaped(writer: *std.Io.Writer, text: []const u8, kind: Escape) Error!void {
    const view = std.unicode.Utf8View.init(text) catch return error.InvalidArgument;
    var iter = view.iterator();
    while (iter.nextCodepointSlice()) |slice| {
        const point = std.unicode.utf8Decode(slice) catch return error.InvalidArgument;
        if (needsEscape(point, kind)) {
            writer.print("\\u{x:0>4}", .{point}) catch return error.OutOfMemory;
        } else {
            writer.writeAll(slice) catch return error.OutOfMemory;
        }
    }
}

const Head = struct { end: usize = 0, bytes: usize = 0 };

fn escapedHead(text: []const u8, budget: usize, kind: Escape) Error!Head {
    const view = std.unicode.Utf8View.init(text) catch return error.InvalidArgument;
    var iter = view.iterator();
    var result: Head = .{};
    while (iter.nextCodepointSlice()) |slice| {
        const point = std.unicode.utf8Decode(slice) catch return error.InvalidArgument;
        const cost = if (needsEscape(point, kind)) 6 else slice.len;
        if (cost > budget - result.bytes) break;
        result.bytes += cost;
        result.end += slice.len;
    }
    return result;
}

test "opening context escapes delimiters and line separators as one attributed line per row" {
    const allocator = std.testing.allocator;
    const rows: []const Row = &.{
        .{ .origin = .primer, .bank = "bank/:]", .key = "ignored", .text = "a<\\[\nβ" },
        .{ .origin = .recall, .bank = "b", .key = "x/y", .text = "🧋\u{0085}\u{2028}\u{2029}" },
    };
    const result = try render(allocator, rows);
    defer allocator.free(result);
    try std.testing.expectEqualStrings(
        "<flows_memory_context>\n" ++
            "[primer:bank\\u002f\\u003a\\u005d] a\\u003c\\u005c\\u005b\\u000aβ\n" ++
            "[b/x\\u002fy] 🧋\\u0085\\u2028\\u2029\n" ++
            "</flows_memory_context>",
        result,
    );
}

test "context byte cap reserves the full shell and clips only the first partial row" {
    const allocator = std.testing.allocator;
    const rows: []const Row = &.{
        .{ .origin = .recall, .bank = "b", .key = "k", .text = "a🧋[" },
        .{ .origin = .recall, .bank = "b", .key = "l", .text = "next" },
    };
    const cap = shell_bytes + "[b/k] ".len + 9;
    var retained = try bounded(allocator, rows, cap);
    defer retained.deinit();
    try std.testing.expectEqual(@as(usize, 1), retained.value.len);
    try std.testing.expectEqualStrings("a🧋", retained.value[0].text);
    const result = try render(allocator, retained.value);
    defer allocator.free(result);
    try std.testing.expect(result.len <= cap);
}
