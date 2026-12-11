//! Argument grammar and bounded model value for the shared files command.
const std = @import("std");
const file_read = @import("file_read.zig");

pub const command = .{
    .name = "files",
    .summary = "Browse a branch's files",
    .args = "[path] [owner/repo]",
    .agent = "run",
};
pub const listing_value_cap = 400;

pub const Input = struct {
    path: []const u8,
    repo: ?[]const u8 = null,
};

pub const Parsed = struct {
    arena: std.heap.ArenaAllocator,
    value: Input,

    pub fn deinit(parsed: *Parsed) void {
        parsed.arena.deinit();
        parsed.* = undefined;
    }
};

pub fn parseArgs(allocator: std.mem.Allocator, input: ?[]const u8) file_read.Error!Parsed {
    var arena = std.heap.ArenaAllocator.init(allocator);
    errdefer arena.deinit();
    const scratch = arena.allocator();
    const args = try scratch.dupe(u8, input orelse "");
    const tokens = try file_read.parseFileArgs(scratch, args);
    if (tokens.len > 2) return error.TooManyArguments;
    return .{ .arena = arena, .value = .{
        .path = if (tokens.len != 0) tokens[0] else "",
        .repo = if (tokens.len == 2) tokens[1] else null,
    } };
}

pub const Entry = struct {
    name: []const u8,
    kind: enum { file, dir },
};

pub const Collator = struct {
    context: ?*anyopaque = null,
    order: *const fn (?*anyopaque, []const u8, []const u8) std.math.Order,

    fn lessThan(collator: Collator, left: Entry, right: Entry) bool {
        if (left.kind != right.kind) return left.kind == .dir;
        return collator.order(collator.context, left.name, right.name) == .lt;
    }
};

/// Returns a stable sorted copy; the caller supplies the host's locale order.
pub fn sortEntries(
    allocator: std.mem.Allocator,
    entries: []const Entry,
    collator: Collator,
) std.mem.Allocator.Error![]Entry {
    const sorted = try allocator.dupe(Entry, entries);
    std.mem.sort(Entry, sorted, collator, Collator.lessThan);
    return sorted;
}

pub fn writeValue(
    writer: *std.Io.Writer,
    repo: []const u8,
    path: []const u8,
    entries: []const Entry,
    truncated: bool,
) std.Io.Writer.Error!void {
    const label = if (path.len == 0) "/" else path;
    try writer.print("{s} in {s}", .{ label, repo });
    if (entries.len == 0) {
        try writer.writeAll(" is empty.");
    } else {
        try writer.writeByte(':');
        for (entries[0..@min(listing_value_cap, entries.len)]) |entry| {
            try writer.writeByte('\n');
            try writer.writeAll(entry.name);
            if (entry.kind == .dir) try writer.writeByte('/');
        }
        if (entries.len > listing_value_cap) {
            try writer.print("\n… and {d} more (the card lists them all)", .{entries.len - listing_value_cap});
        }
    }
    if (truncated) try writer.writeAll("\n(The directory has more entries than one listing shows.)");
}

test "files takes the path before the repository and reuses file quoting" {
    const allocator = std.testing.allocator;
    var root = try parseArgs(allocator, null);
    defer root.deinit();
    try std.testing.expectEqualStrings("", root.value.path);
    try std.testing.expect(root.value.repo == null);
    var directory = try parseArgs(allocator, "\"Meeting Notes\" acme/app");
    defer directory.deinit();
    try std.testing.expectEqualStrings("Meeting Notes", directory.value.path);
    try std.testing.expectEqualStrings("acme/app", directory.value.repo.?);
    try std.testing.expectError(error.TooManyArguments, parseArgs(allocator, "a b c"));
    try std.testing.expectError(error.UnclosedArgument, parseArgs(allocator, "\"open"));
}

test "files orders directories first and bounds the model value" {
    const Fixture = struct {
        fn order(_: ?*anyopaque, left: []const u8, right: []const u8) std.math.Order {
            return std.ascii.orderIgnoreCase(left, right);
        }
    };
    const allocator = std.testing.allocator;
    const entries = try sortEntries(allocator, &.{
        .{ .name = "CHANGELOG.md", .kind = .file },
        .{ .name = "Cargo.lock", .kind = .file },
        .{ .name = "src", .kind = .dir },
    }, .{ .order = Fixture.order });
    defer allocator.free(entries);
    var value = std.Io.Writer.Allocating.init(allocator);
    defer value.deinit();
    try writeValue(&value.writer, "acme/app", "", entries, false);
    try std.testing.expectEqualStrings("/ in acme/app:\nsrc/\nCargo.lock\nCHANGELOG.md", value.written());

    const many: [listing_value_cap + 3]Entry = @splat(.{ .name = "entry", .kind = .file });
    var bounded = std.Io.Writer.Allocating.init(allocator);
    defer bounded.deinit();
    try writeValue(&bounded.writer, "acme/app", "docs", &many, true);
    try std.testing.expectEqual(listing_value_cap + 2, std.mem.count(u8, bounded.written(), "\n"));
    const suffix = "… and 3 more (the card lists them all)\n" ++
        "(The directory has more entries than one listing shows.)";
    try std.testing.expect(std.mem.endsWith(u8, bounded.written(), suffix));
}
