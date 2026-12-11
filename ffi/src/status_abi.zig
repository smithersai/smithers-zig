// SPDX-License-Identifier: AGPL-3.0-or-later
//! C string boundary for working-tree status.
const std = @import("std");
const status = @import("working_status.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const max_path_bytes = 65_536;

pub const Abi = struct {
    allocator: Allocator,
    io: Io,
    reader: status.Reader,

    pub fn workingTreeStatus(abi: Abi, path: ?[*:0]const u8) ?[*:0]u8 {
        const bytes = abi.execute(path) catch return null;
        return bytes.ptr;
    }

    /// The caller supplies a pointer returned by this ABI with its original terminator.
    pub fn freeString(abi: Abi, value: ?[*:0]u8) void {
        if (value) |pointer| abi.allocator.free(std.mem.span(pointer));
    }

    fn execute(abi: Abi, raw: ?[*:0]const u8) Allocator.Error![:0]u8 {
        const pointer = raw orelse return abi.reject(.invalid_argument, "store_path must not be null");
        const path = boundedPath(pointer) orelse return abi.reject(.invalid_argument, "store_path exceeds the length limit");
        if (!std.unicode.utf8ValidateSlice(path)) return abi.reject(.invalid_argument, "store_path must contain valid UTF-8");
        var snapshot_arena: std.heap.ArenaAllocator = .init(abi.allocator);
        defer snapshot_arena.deinit();
        const arena = snapshot_arena.allocator();
        const outcome = abi.reader.read(abi.reader.context, arena, abi.io, path) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.Canceled => return abi.reject(.internal, "working-tree status read was interrupted"),
        };
        switch (outcome) {
            .err => |fault| return abi.encode(fault.envelope()),
            .snapshot => |snapshot| {
                const projection = status.project(arena, abi.allocator, snapshot) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.InvalidSnapshot => return abi.reject(.internal, "repository returned an invalid status snapshot"),
                    error.DiffComplexityExceeded => return abi.reject(.internal, "working-tree diff exceeded the edit-search budget"),
                };
                return abi.encode(projection);
            },
        }
    }

    fn reject(abi: Abi, code: status.FfiErrorCode, message: []const u8) Allocator.Error![:0]u8 {
        return abi.encode((status.FfiError{ .code = code, .message = message }).envelope());
    }

    fn encode(abi: Abi, value: anytype) Allocator.Error![:0]u8 {
        const bytes = try std.json.Stringify.valueAlloc(abi.allocator, value, .{});
        defer abi.allocator.free(bytes);
        return abi.allocator.dupeSentinel(u8, bytes, 0);
    }
};

fn boundedPath(pointer: [*:0]const u8) ?[]const u8 {
    for (0..max_path_bytes + 1) |index| {
        if (pointer[index] == 0) return pointer[0..index];
    }
    return null;
}

/// The composition root supplies the same allocator and live services on
/// every invocation. The C functions borrow paths and return owned strings.
pub fn exportWorkingTreeStatus(comptime provide: fn () Abi) void {
    const Bindings = struct {
        fn statusCall(path: ?[*:0]const u8) callconv(.c) ?[*:0]u8 {
            return provide().workingTreeStatus(path);
        }

        fn freeCall(token: ?[*:0]u8) callconv(.c) void {
            provide().freeString(token);
        }
    };
    @export(&Bindings.statusCall, .{ .name = "smithers_get_working_tree_status" });
    @export(&Bindings.freeCall, .{ .name = "smithers_free_string" });
}

test "working status keeps C string ownership and typed native refusals" {
    const Fixture = struct {
        reads: usize = 0,

        fn read(context: ?*anyopaque, _: Allocator, io: Io, path: []const u8) (Allocator.Error || Io.Cancelable)!status.Read {
            try io.checkCancel();
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            fixture.reads += 1;
            if (!std.mem.eql(u8, path, "/repo")) return .{ .err = .{ .code = .not_found, .message = "repository not found" } };
            return .{ .snapshot = .{
                .backend = .jj,
                .working_commit = "cafebabe",
                .change_id = "qzpqrxvynmw",
                .parents = &.{"deadbeef"},
                .bookmarks = &.{
                    .{ .name = "other", .commits = &.{"f00d"} },
                    .{ .name = "feature", .commits = &.{"cafebabe"} },
                    .{ .name = "branch", .commits = &.{"deadbeef"} },
                },
                .changes = &.{
                    .{ .path = "z.txt", .after = .{ .file = "new" } },
                    .{ .path = "b.txt", .before = .{ .file = "\xff" } },
                    .{ .path = "a.txt", .before = .{ .file = "same\r\nold" }, .after = .{ .file = "same\nnew\n" } },
                },
            } };
        }
    };
    var fixture: Fixture = .{};
    const abi: Abi = .{ .allocator = std.testing.allocator, .io = std.testing.io, .reader = .{ .context = &fixture, .read = Fixture.read } };
    const absent = abi.workingTreeStatus(null).?;
    defer abi.freeString(absent);
    try std.testing.expectEqualStrings("{\"error\":\"store_path must not be null\",\"code\":\"invalid_argument\"}", std.mem.span(absent));
    const malformed = abi.workingTreeStatus("/\xff").?;
    defer abi.freeString(malformed);
    try std.testing.expectEqualStrings("{\"error\":\"store_path must contain valid UTF-8\",\"code\":\"invalid_argument\"}", std.mem.span(malformed));
    try std.testing.expectEqual(@as(usize, 0), fixture.reads);

    const missing = abi.workingTreeStatus("/missing").?;
    defer abi.freeString(missing);
    try std.testing.expectEqualStrings("{\"error\":\"repository not found\",\"code\":\"not_found\"}", std.mem.span(missing));
    const healthy = abi.workingTreeStatus("/repo").?;
    defer abi.freeString(healthy);
    try std.testing.expectEqualStrings(
        "{\"backend\":\"jj\",\"branch\":\"branch\",\"head\":\"qzpqrxvy\",\"changes\":[" ++
            "{\"path\":\"a.txt\",\"status\":\"modified\",\"staged\":true,\"add\":1,\"del\":1}," ++
            "{\"path\":\"b.txt\",\"status\":\"deleted\",\"staged\":true,\"add\":0,\"del\":0}," ++
            "{\"path\":\"z.txt\",\"status\":\"added\",\"staged\":true,\"add\":1,\"del\":0}]}",
        std.mem.span(healthy),
    );
    try std.testing.expectEqual(@as(usize, 2), fixture.reads);
    abi.freeString(null);
}
