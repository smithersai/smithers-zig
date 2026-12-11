//! Seeded request grammar modeled on `jj-wasm/tests/support/parser_corpus.rs`.
const std = @import("std");
const wire = @import("../jj_wasm.zig");
const Allocator = std.mem.Allocator;

pub const default_seed = 20_260_904;
pub const default_cases = 256;
pub const max_cases = 100_000;
pub const Tag = std.meta.Tag(wire.Request.Operation);
pub const tags = [_]Tag{ .init, .snapshot, .restore, .diff, .workspaceAdd, .workspaceForget, .status, .opRestore };

pub const Random = struct {
    state: u32,

    pub fn next(random: *Random) u32 {
        random.state = random.state *% 1_664_525 +% 1_013_904_223;
        return random.state;
    }

    /// The caller owns the raw bytes. The state advances exactly as in the pinned generator.
    pub fn raw(random: *Random, allocator: Allocator, index: u32) Allocator.Error![]u8 {
        const lengths = [_]usize{ 0, 1, 255, 256, 257, 65_535, 65_536, 65_537 };
        const kind = index % 10;
        const len = if (kind < lengths.len) lengths[kind] else random.next() % 4_097;
        const bytes = try allocator.alloc(u8, len);
        for (bytes) |*byte| byte.* = @truncate(random.next() >> 24);
        return bytes;
    }
};

pub const Example = struct {
    tag: Tag,
    root: []const u8,
    first: []const u8,
    second: []const u8,

    /// The caller's arena owns the generated fields. Paths are logical fixture names.
    pub fn init(allocator: Allocator, seed: u32, index: u32) Allocator.Error!Example {
        const text = try std.fmt.allocPrint(allocator, "seed {d} case {d} \"\\\n文件🚀", .{ seed, index });
        const tag = tags[index % tags.len];
        const first = switch (tag) {
            .init, .status => "",
            .snapshot => try std.fmt.allocPrint(allocator, "message {s}\x00end", .{text}),
            .restore => try std.fmt.allocPrint(allocator, "revision {s}", .{text}),
            .diff => try std.fmt.allocPrint(allocator, "from {s}", .{text}),
            .workspaceAdd, .workspaceForget => try std.fmt.allocPrint(allocator, "name {s}", .{text}),
            .opRestore => try std.fmt.allocPrint(allocator, "operation {s}", .{text}),
        };
        const second = switch (tag) {
            .diff => try std.fmt.allocPrint(allocator, "to {s}", .{text}),
            .workspaceAdd => try std.fmt.allocPrint(allocator, "/fixture/workspace/{s}", .{text}),
            else => "",
        };
        return .{ .tag = tag, .root = try std.fmt.allocPrint(allocator, "/fixture/repo/{s}", .{text}), .first = first, .second = second };
    }

    pub fn encode(example: Example, allocator: Allocator) Allocator.Error![]u8 {
        const root = example.root;
        return switch (example.tag) {
            .init, .status => std.json.Stringify.valueAlloc(allocator, .{ .op = @tagName(example.tag), .root = root }, .{}),
            .snapshot => std.json.Stringify.valueAlloc(allocator, .{ .op = "snapshot", .root = root, .message = example.first }, .{}),
            .restore => std.json.Stringify.valueAlloc(allocator, .{ .op = "restore", .root = root, .changeId = example.first }, .{}),
            .diff => std.json.Stringify.valueAlloc(allocator, .{ .op = "diff", .root = root, .from = example.first, .to = example.second }, .{}),
            .workspaceAdd => std.json.Stringify.valueAlloc(allocator, .{ .op = "workspaceAdd", .root = root, .name = example.first, .path = example.second }, .{}),
            .workspaceForget => std.json.Stringify.valueAlloc(allocator, .{ .op = "workspaceForget", .root = root, .name = example.first }, .{}),
            .opRestore => std.json.Stringify.valueAlloc(allocator, .{ .op = "opRestore", .root = root, .operationId = example.first }, .{}),
        };
    }

    /// Compare each decoded field independently of the encoder.
    pub fn matches(example: Example, request: wire.Request) bool {
        if (!eql(example.root, request.root) or example.tag != std.meta.activeTag(request.operation)) return false;
        return switch (request.operation) {
            .init, .status => true,
            .snapshot => |args| args.message != null and eql(example.first, args.message.?),
            .restore => |args| eql(example.first, args.changeId),
            .diff => |args| eql(example.first, args.from) and eql(example.second, args.to),
            .workspaceAdd => |args| eql(example.first, args.name) and eql(example.second, args.path),
            .workspaceForget => |args| eql(example.first, args.name),
            .opRestore => |args| eql(example.first, args.operationId),
        };
    }
};

/// Every variant is invalid by construction. The caller owns the returned bytes.
pub fn rejected(allocator: Allocator, seed: u32, index: u32, example: Example, encoded: []const u8) Allocator.Error![]u8 {
    const tag = @tagName(example.tag);
    return switch ((index / tags.len) % 10) {
        0 => std.json.Stringify.valueAlloc(allocator, .{ .op = tag }, .{}),
        1 => std.json.Stringify.valueAlloc(allocator, .{ .op = tag, .root = @as(?[]const u8, null) }, .{}),
        2 => std.json.Stringify.valueAlloc(allocator, .{ .op = tag, .root = [_][]const u8{"string inside an array"} }, .{}),
        3 => std.json.Stringify.valueAlloc(allocator, .{ .op = tag, .root = .{ .root = "nested" } }, .{}),
        4 => std.json.Stringify.valueAlloc(allocator, .{ .op = false, .root = example.root }, .{}),
        5 => std.fmt.allocPrint(allocator, "{{\"op\":\"unknown-{d}-{d}\",\"root\":\"/fixture/repo\"}}", .{ seed, index }),
        6 => allocator.dupe(u8, encoded[0 .. encoded.len - 1]),
        7 => std.mem.concat(allocator, u8, &.{ encoded, "\x00" }),
        8 => std.mem.concat(allocator, u8, &.{ "{\"root\":\"/fixture/duplicate\",", encoded[1..] }),
        else => std.json.Stringify.valueAlloc(allocator, .{ .op = tag, .root = @as(u64, seed) << 32 | index }, .{}),
    };
}

fn eql(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}
