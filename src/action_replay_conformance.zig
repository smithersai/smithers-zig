const std = @import("std");
const action = @import("action_declaration.zig");
const engine = @import("engine.zig");
const fault = @import("flow_fault.zig");
const plan = @import("plan.zig");
const storage = @import("engine_store.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;

test "a restored sealed action reuses the first result through the current outcome decoder" {
    const Fixture = struct {
        calls: u64 = 0,
        reads: u64 = 0,
        refused: u64 = 0,
        mode: enum { accept, reject, cancel } = .accept,

        fn run(pointer: ?*anyopaque, _: Allocator, _: Io, request: engine.ActionRequest) engine.RuntimeError!engine.ActionOutcome {
            const fixture: *@This() = @ptrCast(@alignCast(pointer.?));
            if (request.invocation_key == null or !std.mem.eql(u8, request.step.id, "first"))
                return error.ActionDispatchFailed;
            fixture.calls += 1;
            return .{ .success = .{ .string = "private stored response" } };
        }

        fn encode(_: ?*anyopaque, _: Allocator, _: Io, value: Json) engine.RuntimeError!Json {
            return value;
        }

        fn validate(pointer: ?*anyopaque, _: Allocator, _: Io, value: Json) engine.RuntimeError!void {
            const fixture: *@This() = @ptrCast(@alignCast(pointer.?));
            fixture.reads += 1;
            if (fixture.mode == .cancel) return error.Canceled;
            if (fixture.mode == .reject or value != .string) return error.ActionDispatchFailed;
        }

        fn report(pointer: ?*anyopaque, _: engine.action_replay.JournalDecodeError) void {
            const fixture: *@This() = @ptrCast(@alignCast(pointer.?));
            fixture.refused += 1;
        }

        fn now(_: ?*anyopaque, _: Io) i64 {
            return 100;
        }

        fn observe(_: ?*anyopaque, _: []const u8, _: u64, _: engine.Status, _: usize) void {}
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const store: storage.FileStore = .{ .directory = tmp.dir, .digest = .standard };
    const reopened: storage.FileStore = .{ .directory = tmp.dir, .digest = .standard };
    var arena_state: std.heap.ArenaAllocator = .init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const key = try std.json.parseFromSliceLeaky(Json, arena, "{\"volume\":7}", .{});
    var fixture: Fixture = .{};
    const codec: action.Codec = .{ .identity = .null, .context = &fixture, .apply = Fixture.encode, .validate_recorded = Fixture.validate };
    const original: action.Declaration = .{
        .name = "Replay/original",
        .implementation_version = "fixed",
        .idempotency_key = .{ .object = key.object },
        .payload = codec,
        .success = codec,
        .failure = codec,
    };
    var current = original;
    current.name = "Replay/renamed";
    current.success.identity = .{ .string = "current success schema" };
    var catalog: action.Catalog = .{ .items = &.{ original, current } };
    const first = try original.call(arena, "first", .null);
    const follow = try current.callWithInputs(arena, "second", &.{ .{ .literal = .null }, .{ .ref = .{ .from = "first" } } });
    var compiled = try plan.compile(allocator, .standard, .{ .plan_id = "memo", .flow = "Replay/host", .nodes = &.{ first, follow } });
    defer compiled.deinit();
    var faults = try fault.Registry.initFlow(allocator, io);
    defer faults.deinit();
    var random = std.Random.DefaultPrng.init(0);
    var runtime: engine.Runtime = .{
        .allocator = allocator,
        .io = io,
        .store = store.service(),
        .actions = .{ .context = &fixture, .run = Fixture.run },
        .clock = .{ .context = null, .now_ms = Fixture.now },
        .digest = .standard,
        .random = random.random(),
        .policy = .{ .initial_ms = 1, .factor = 1, .max_ms = 1, .max_attempts = 1 },
        .observer = .{ .context = null, .transition = Fixture.observe },
        .transient_retries = catalog.transientRetries(&faults),
        .replay_diagnostics = .{
            .object_id = "fixture-host",
            .code_version = "verified-build",
            .observer = .{ .context = &fixture, .failed = Fixture.report },
        },
    };
    try std.testing.expectEqual(.pending, try runtime.admit("same-run", compiled, .null));
    try std.testing.expectEqual(.pending, try runtime.advance("same-run", compiled));
    runtime.store = reopened.service();
    fixture.mode = .cancel;
    try std.testing.expectError(error.Canceled, runtime.advance("same-run", compiled));
    fixture.mode = .accept;
    try std.testing.expectEqual(.completed, try runtime.advance("same-run", compiled));
    try std.testing.expectEqual(.completed, try runtime.advance("same-run", compiled));
    var completed = try runtime.poll("same-run");
    defer completed.deinit();
    try std.testing.expectEqual(1, completed.state.actionResults.len);
    try std.testing.expectEqual(0, completed.state.actionResults[0].index);
    try std.testing.expectEqual(2, completed.state.settled.len);
    try std.testing.expectEqualStrings(completed.state.settled[0].string, completed.state.result.?.string);
    try std.testing.expectEqual(1, fixture.calls);
    try std.testing.expectEqual(2, fixture.reads);
    try std.testing.expectEqual(0, fixture.refused);

    try std.testing.expectEqual(.pending, try runtime.admit("incompatible", compiled, .null));
    try std.testing.expectEqual(.pending, try runtime.advance("incompatible", compiled));
    fixture.mode = .reject;
    try std.testing.expectEqual(.failed, try runtime.advance("incompatible", compiled));
    var failed = try runtime.poll("incompatible");
    defer failed.deinit();
    try std.testing.expect(failed.state.failure == null);
    const defect = failed.state.defect.?.object;
    try std.testing.expectEqual(4, defect.count());
    try std.testing.expectEqualStrings("JournalDecodeError", defect.get("_tag").?.string);
    try std.testing.expectEqualStrings(current.name, defect.get("stepTag").?.string);
    try std.testing.expectEqualStrings("fixture-host", defect.get("objectId").?.string);
    try std.testing.expectEqualStrings("verified-build", defect.get("codeVersion").?.string);
    try std.testing.expectEqual(2, fixture.calls);
    try std.testing.expectEqual(3, fixture.reads);
    try std.testing.expectEqual(1, fixture.refused);
}
