// SPDX-License-Identifier: AGPL-3.0-or-later
//! Offline working-tree status laws from the pinned smithers-ffi tests.
const std = @import("std");
const status = @import("../working_status.zig");
const status_abi = @import("../status_abi.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;

pub const default_seed: u64 = 0x5eed_2026;
pub const default_cases: u32 = 256;
pub const max_cases: u32 = 100_000;
pub const Options = struct { seed: u64 = default_seed, cases: u32 = default_cases };
pub const Report = struct { seed: u64, cases: u32, reads: u32, response_sha256: [32]u8 };
pub const Error = Allocator.Error || Io.Cancelable || error{
    InvalidCaseCount,
    NullResponse,
    InvalidResponseText,
    SnapshotProjectionMismatch,
    UnexpectedReadCount,
};

const max_lines = 8;
const path = "/fixture/repository/雪🚀";
const filename = "src/\"例子🚀\".txt";
const labels = [_][]const u8{ "a", "b", "é", "雪", "🚀" };
const fixed_parent = "deadbeef";
const fixed_commit = "cafebabe";
const change = "qzpqrxvynmw";
const head = "qzpqrxvy";

/// Both ABI calls per case read the same immutable snapshot. A repeated call
/// returns its own owned C string with the same complete response bytes.
pub fn run(allocator: Allocator, io: Io, options: Options) Error!Report {
    if (options.cases == 0 or options.cases > max_cases) return error.InvalidCaseCount;
    var random: Random = .{ .state = options.seed ^ 0xa076_1d64_78bd_642f };
    var hash = std.crypto.hash.sha2.Sha256.init(.{});
    var read_count: u32 = 0;
    const request = try allocator.dupeSentinel(u8, path, 0);
    defer allocator.free(request);
    for (0..options.cases) |index| {
        try io.checkCancel();
        var memory = std.heap.ArenaAllocator.init(allocator);
        defer memory.deinit();
        const arena = memory.allocator();
        const before = random.lines();
        const after = random.lines();
        const old_bytes = try before.encode(arena, random.next() & 1 == 1, random.next() & 1 == 1);
        const new_bytes = try after.encode(arena, random.next() & 1 == 1, random.next() & 1 == 1);
        const backend: []const u8 = if (index % 2 == 0) "jj" else "git";
        const bookmarks: []const status.Bookmark = if (index % 3 == 0) &.{.{
            .name = "unrelated",
            .commits = &.{"aabbccdd"},
        }} else &.{
            .{ .name = "working-copy", .commits = &.{fixed_commit} },
            .{ .name = "branch/雪", .commits = &.{fixed_parent} },
            .{ .name = "a-unrelated", .commits = &.{"aabbccdd"} },
        };
        const changes = [_]status.TreeChange{.{
            .path = filename,
            .before = .{ .file = old_bytes },
            .after = .{ .file = new_bytes },
        }};
        var captured: Fixture = .{ .expected_path = request, .outcome = .{ .snapshot = .{
            .backend = if (index % 2 == 0) .jj else .git,
            .change_id = change,
            .working_commit = fixed_commit,
            .parents = &.{ "aabb1100", fixed_parent },
            .bookmarks = bookmarks,
            .changes = &changes,
        } } };
        const abi = captured.abi(allocator, io);
        const shared = commonLines(before, after);
        const expected = try std.json.Stringify.valueAlloc(arena, .{
            .backend = backend,
            .branch = if (index % 3 == 0) head else "branch/雪",
            .head = head,
            .changes = .{.{
                .path = filename,
                .status = "modified",
                .staged = true,
                .add = after.len - shared,
                .del = before.len - shared,
            }},
        }, .{});
        const first = abi.workingTreeStatus(request.ptr) orelse return error.NullResponse;
        defer abi.freeString(first);
        const second = abi.workingTreeStatus(request.ptr) orelse return error.NullResponse;
        defer abi.freeString(second);
        const response = std.mem.span(first);
        const repeated = std.mem.span(second);
        if (!std.unicode.utf8ValidateSlice(response) or !std.unicode.utf8ValidateSlice(repeated)) return error.InvalidResponseText;
        if (first == second or !std.mem.eql(u8, response, expected) or !std.mem.eql(u8, repeated, expected)) return error.SnapshotProjectionMismatch;
        if (captured.reads != 2) return error.UnexpectedReadCount;
        read_count += captured.reads;
        var len: [4]u8 = undefined;
        std.mem.writeInt(u32, &len, @intCast(response.len), .little);
        hash.update(&len);
        hash.update(response);
    }
    return .{ .seed = options.seed, .cases = options.cases, .reads = read_count, .response_sha256 = hash.finalResult() };
}

const LogicalLines = struct {
    ids: [max_lines]u8,
    len: usize,

    fn encode(lines: LogicalLines, allocator: Allocator, crlf: bool, final_newline: bool) Allocator.Error![]u8 {
        const newline = if (crlf) "\r\n" else "\n";
        var bytes = std.ArrayList(u8).empty;
        defer bytes.deinit(allocator);
        for (lines.ids[0..lines.len], 0..) |id, index| {
            try bytes.appendSlice(allocator, labels[id]);
            if (index + 1 < lines.len or final_newline) try bytes.appendSlice(allocator, newline);
        }
        return bytes.toOwnedSlice(allocator);
    }
};

/// Independent LCS oracle over generated logical line IDs. It never calls the
/// line edit engine or decodes the bytes that were supplied to the FFI.
fn commonLines(before: LogicalLines, after: LogicalLines) usize {
    var table: [max_lines + 1][max_lines + 1]u8 = @splat(@splat(0));
    for (before.ids[0..before.len], 1..) |left, row| {
        for (after.ids[0..after.len], 1..) |right, column| {
            table[row][column] = if (left == right)
                table[row - 1][column - 1] + 1
            else
                @max(table[row - 1][column], table[row][column - 1]);
        }
    }
    return table[before.len][after.len];
}

const Random = struct {
    state: u64,

    fn next(random: *Random) u64 {
        var value = random.state;
        value ^= value << 13;
        value ^= value >> 7;
        value ^= value << 17;
        random.state = value;
        return value;
    }

    fn lines(random: *Random) LogicalLines {
        var logical: LogicalLines = .{ .ids = @splat(0), .len = @intCast(random.next() % (max_lines + 1)) };
        for (logical.ids[0..logical.len]) |*id| id.* = @intCast(random.next() % labels.len);
        return logical;
    }
};

pub const Fixture = struct {
    expected_path: []const u8,
    outcome: (Allocator.Error || Io.Cancelable)!status.Read,
    reads: u32 = 0,

    pub fn abi(fixture: *Fixture, allocator: Allocator, io: Io) status_abi.Abi {
        return .{ .allocator = allocator, .io = io, .reader = .{ .context = fixture, .read = read } };
    }

    fn read(context: ?*anyopaque, _: Allocator, io: Io, value: []const u8) (Allocator.Error || Io.Cancelable)!status.Read {
        try io.checkCancel();
        const fixture: *Fixture = @ptrCast(@alignCast(context.?));
        fixture.reads += 1;
        if (!std.mem.eql(u8, value, fixture.expected_path)) return .{ .err = .{ .code = .not_found, .message = "fixture repository not found" } };
        return fixture.outcome;
    }
};
