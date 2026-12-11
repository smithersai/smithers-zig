//! Bind native status and diff renderers to an injected materialized tree reader.
const std = @import("std");
const wire = @import("../jj_wasm.zig");
const render = @import("render.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;

pub const StatusSnapshot = struct { changes: []const render.StatusChange, change_id: []const u8 };
pub const StatusRead = union(enum) { snapshot: StatusSnapshot, err: wire.OpError };
pub const DiffRead = union(enum) { entries: []const render.DiffEntry, err: wire.OpError };

pub const TreeReader = struct {
    context: ?*anyopaque,
    /// The reader returns an ordered, consistent diff snapshot in the request arena.
    diff: *const fn (?*anyopaque, Allocator, Io, []const u8, []const u8, []const u8) wire.HostError!DiffRead,
    /// The reader returns working-copy changes and their corresponding change id.
    status: *const fn (?*anyopaque, Allocator, Io, []const u8) wire.HostError!StatusRead,
};

pub const RenderEngine = struct {
    allocator: Allocator,
    tree: TreeReader,
    repository: wire.Engine,

    pub fn service(engine: *RenderEngine) wire.Engine {
        return .{ .context = engine, .apply = apply };
    }

    fn apply(context: ?*anyopaque, arena: Allocator, io: Io, request: wire.Request) wire.HostError!wire.Result {
        const engine: *RenderEngine = @ptrCast(@alignCast(context.?));
        const tree = engine.tree;
        switch (request.operation) {
            .diff => |diff| {
                const read = try tree.diff(tree.context, arena, io, request.root, diff.from, diff.to);
                switch (read) {
                    .err => |fault| return .{ .err = fault },
                    .entries => |entries| {
                        const text = render.gitDiff(engine.allocator, entries, wire.max_response_bytes) catch |err| return renderingFailure(err);
                        defer engine.allocator.free(text);
                        return .{ .ok = .{ .diff = .{ .diff = try arena.dupe(u8, text) } } };
                    },
                }
            },
            .status => {
                const read = try tree.status(tree.context, arena, io, request.root);
                switch (read) {
                    .err => |fault| return .{ .err = fault },
                    .snapshot => |snapshot| {
                        const text = render.status(engine.allocator, snapshot.changes, snapshot.change_id) catch |err| return renderingFailure(err);
                        defer engine.allocator.free(text);
                        return .{ .ok = .{ .status = .{ .status = try arena.dupe(u8, text) } } };
                    },
                }
            },
            else => return engine.repository.apply(engine.repository.context, arena, io, request),
        }
    }

    fn renderingFailure(err: render.Error) wire.HostError!wire.Result {
        return switch (err) {
            error.DiffOutputLimit => .{ .err = .{ .code = .unknown, .message = "diff output exceeded the byte ceiling" } },
            error.DiffComplexityExceeded => .{ .err = .{ .code = .unknown, .message = "diff exceeded the edit-search budget" } },
            error.InvalidTreeDiff => .{ .err = .{ .code = .unknown, .message = "repository returned invalid tree material" } },
            error.OutOfMemory => error.OutOfMemory,
        };
    }
};

test "WASI call renders a guarded snapshot and retains typed reader refusals" {
    const Fixture = struct {
        calls: usize = 0,

        fn admit(_: ?*anyopaque, _: Io, request: wire.Request) wire.HostError!bool {
            return std.mem.eql(u8, request.root, "/repo");
        }

        fn diff(context: ?*anyopaque, _: Allocator, _: Io, _: []const u8, _: []const u8, _: []const u8) wire.HostError!DiffRead {
            const state: *@This() = @ptrCast(@alignCast(context.?));
            state.calls += 1;
            return .{ .err = .{ .code = .invalid_ref, .message = "missing revision" } };
        }

        fn status(context: ?*anyopaque, _: Allocator, _: Io, _: []const u8) wire.HostError!StatusRead {
            const state: *@This() = @ptrCast(@alignCast(context.?));
            state.calls += 1;
            return .{ .snapshot = .{ .changes = &.{.{ .path = "note.txt", .kind = .added }}, .change_id = "kxy" } };
        }

        fn apply(_: ?*anyopaque, _: Allocator, _: Io, _: wire.Request) wire.HostError!wire.Result {
            return .{ .ok = .unit };
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var fixture: Fixture = .{};
    var engine: RenderEngine = .{
        .allocator = allocator,
        .tree = .{ .context = &fixture, .diff = Fixture.diff, .status = Fixture.status },
        .repository = .{ .context = null, .apply = Fixture.apply },
    };
    const reactor: wire.Call = .{ .authority = .{ .context = null, .admit = Fixture.admit }, .engine = engine.service() };
    const denied = try reactor.callJson(allocator, io, "{\"op\":\"status\",\"root\":\"/foreign\"}");
    defer allocator.free(denied);
    try std.testing.expectEqual(@as(usize, 0), fixture.calls);
    const result = try reactor.callJson(allocator, io, "{\"op\":\"status\",\"root\":\"/repo\"}");
    defer allocator.free(result);
    try std.testing.expectEqualStrings("{\"ok\":{\"status\":\"Working copy changes:\\nA note.txt\\nWorking copy  (@) : kxy\\n\"}}", result);
    const invalid = try reactor.callJson(allocator, io, "{\"op\":\"diff\",\"root\":\"/repo\",\"from\":\"gone\",\"to\":\"main\"}");
    defer allocator.free(invalid);
    try std.testing.expectEqualStrings("{\"err\":{\"code\":\"invalid_ref\",\"message\":\"missing revision\",\"command\":\"jj diff --from gone --to main --git\"}}", invalid);
    try std.testing.expectEqual(@as(usize, 2), fixture.calls);
}
