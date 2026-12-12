//! Synthetic seat and native durable cell, without live model or tool calls.
const std = @import("std");
const action = @import("markdown_action.zig");
const host = @import("markdown_cell.zig");
const capability = @import("../capability.zig");
const catalog = @import("../codemode/catalog.zig");
const chain = @import("../codemode/chain.zig");
const runner = @import("../codemode/runner.zig");
const cell = @import("../harness/session.zig");
const storage = @import("../engine_store.zig");
const crypto = @import("../crypto.zig");
const engine = @import("../engine.zig");
const keys = @import("../keys.zig");

const Fixture = struct {
    chain: chain.Chain,
    proposals: usize = 0,
    evaluated: usize = 0,
    closed: usize = 0,
    seat_proof: u8 = 'a',
    park_once: bool = false,

    fn now(_: ?*anyopaque, _: std.Io) i64 {
        return 100;
    }

    fn resolve(context: ?*anyopaque, _: std.mem.Allocator, _: std.Io, request: action.Request) engine.RuntimeError!host.Seat {
        const self: *Fixture = @ptrCast(@alignCast(context orelse return error.ActionDispatchFailed));
        if (!std.mem.eql(u8, request.prompt, "Synthetic review")) return error.ActionDispatchFailed;
        return .{
            .name = "fixture",
            .model = "synthetic-model",
            .execution_digest = @splat(self.seat_proof),
            .author = .{ .context = context, .propose = propose },
            .chain = self.chain,
            .scope = .{ .context = context, .close = close },
        };
    }

    fn close(context: ?*anyopaque, _: std.Io) void {
        const self: *Fixture = @ptrCast(@alignCast(context orelse return));
        self.closed += 1;
    }

    fn propose(context: ?*anyopaque, _: std.mem.Allocator, _: std.Io, request: cell.Request) cell.HarnessError!cell.Proposal {
        const self: *Fixture = @ptrCast(@alignCast(context orelse return error.AuthorUnavailable));
        self.proposals += 1;
        if (request.remaining_ms > 700 or request.tools.len != 0) return error.InvalidState;
        return .{ .source_reply = "\x60\x60\x60zig\npub fn main() void {}\n\x60\x60\x60" };
    }

    fn interpret(context: *const anyopaque, allocator: std.mem.Allocator, _: std.Io, script: runner.Script, _: runner.Handler) runner.ScriptFailure!runner.OwnedOutcome {
        const self: *Fixture = @ptrCast(@alignCast(@constCast(context)));
        self.evaluated += 1;
        if (!std.mem.eql(u8, script.text, "pub fn main() void {}")) return error.ReplayDivergence;
        const arena = try allocator.create(std.heap.ArenaAllocator);
        arena.* = .init(allocator);
        if (self.park_once) {
            self.park_once = false;
            return .{ .arena = arena, .value = .{ .park = .{ .code = .approval, .message = "Synthetic" } } };
        }
        return .{ .arena = arena, .value = .{ .done = .{ .integer = 42 } } };
    }

    fn authorize(_: ?*anyopaque, _: std.Io, _: chain.Authorization) chain.AuthorizeError!void {
        return error.Denied;
    }

    fn wake(_: ?*anyopaque, _: std.mem.Allocator, _: std.Io, request: action.Request, _: u64, code: cell.ParkCode) engine.RuntimeError!bool {
        const value = request.resume_value orelse return false;
        return code == .approval and value == .bool and value.bool;
    }
};

test "reviewed cell preserves settled source, refuses seat drift, and checks each exact wake" {
    if (@import("builtin").os.tag != .linux and @import("builtin").os.tag != .macos) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const store: storage.FileStore = .{ .directory = tmp.dir, .digest = .standard };
    var tools = try catalog.Catalog.make(allocator, .standard, &.{});
    defer tools.deinit();
    var scope: Fixture = undefined;
    scope = .{ .chain = .{
        .interpreter = .{ .context = &scope, .run_fn = Fixture.interpret },
        .store = store.service(),
        .catalog = &tools,
        .authorize = .{ .context = null, .check = Fixture.authorize },
        .digest = .standard,
    } };
    var cells: host.Executor = .{
        .store = store.service(),
        .clock = .{ .context = null, .now = Fixture.now },
        .digest = .standard,
        .seats = .{ .context = &scope, .resolve = Fixture.resolve },
        .wake = .{ .context = null, .authorize = Fixture.wake },
    };
    var ceiling = try capability.CapabilitySet.fromPatterns(allocator, &.{try capability.parsePattern("model:call:synthetic-model")});
    defer ceiling.deinit();
    var tool_ceiling = try capability.CapabilitySet.fromPatterns(allocator, &.{});
    defer tool_ceiling.deinit();
    var overbroad = try capability.CapabilitySet.fromGroups(allocator, &.{});
    defer overbroad.deinit();
    const key = try keys.deriveKey(arena, .standard, .{ .string = "synthetic-step" });
    var request: action.Request = .{
        .execution_id = "fixture-completion",
        .step = key,
        .attempt = 1,
        .lease_until_ms = 800,
        .fence = .{ .owner = .{ .host_id = "host", .pid = 12, .nonce = "fixture-owner" }, .revision = 4 },
        .flow = "review",
        .seats = &.{"fixture"},
        .prompt = "Synthetic review",
        .resume_value = null,
        .authority = &ceiling,
    };
    const callable = cells.service();
    try std.testing.expectEqual(@as(i64, 42), (try callable.run(callable.context, arena, io, request)).success.integer);
    request.fence.revision += 1;
    request.executable_authority = &overbroad;
    try std.testing.expectError(error.CapabilityOutsideGrant, callable.run(callable.context, arena, io, request));
    request.executable_authority = &tool_ceiling;
    try std.testing.expectEqual(@as(i64, 42), (try callable.run(callable.context, arena, io, request)).success.integer);
    try std.testing.expectEqual(@as(usize, 1), scope.proposals);
    try std.testing.expectEqual(@as(usize, 1), scope.evaluated);
    scope.seat_proof = 'b';
    try std.testing.expectError(error.ExecutionIdentityConflict, callable.run(callable.context, arena, io, request));
    try std.testing.expectEqual(@as(usize, 1), scope.proposals);

    request.execution_id = "fixture-approval";
    scope.park_once = true;
    const waiting = (try callable.run(callable.context, arena, io, request)).park;
    try std.testing.expectEqualStrings("approval", waiting.reason);
    request.resume_value = .{ .bool = false };
    const held = (try callable.run(callable.context, arena, io, request)).park;
    try std.testing.expectEqualStrings(waiting.token.?, held.token.?);
    try std.testing.expectEqual(@as(usize, 2), scope.evaluated);
    request.resume_value = .{ .bool = true };
    try std.testing.expectEqual(@as(i64, 42), (try callable.run(callable.context, arena, io, request)).success.integer);
    try std.testing.expectEqual(@as(usize, 3), scope.evaluated);
    try std.testing.expectEqual(@as(usize, 6), scope.closed);
}
