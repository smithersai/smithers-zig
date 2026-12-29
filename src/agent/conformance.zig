//! Conformance for a pinned launch, owner-fenced approval, and exact cell replay.
const std = @import("std");
const agent = @import("session.zig");
const markdown = @import("markdown_action.zig");
const claimed = @import("../claimed_runtime.zig");
const capability = @import("../capability.zig");
const engine = @import("../engine.zig");
const graph = @import("../plan.zig");
const registry = @import("../registry.zig");
const harness = @import("../harness/session.zig");
const runner = @import("../codemode/runner.zig");
const catalog = @import("../codemode/catalog.zig");
const storage = @import("../engine_store.zig");
const runs = @import("../run_store.zig");
const crypto = @import("../crypto.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;

test "agent parks a pinned cell on approval and resumes the exact source under the run fence" {
    const builtin = @import("builtin");
    if (builtin.os.tag != .linux and builtin.os.tag != .macos) return error.SkipZigTest;
    const Fixture = struct {
        tools: *const catalog.Catalog,
        chars: []const u8 = "test task",
        model: []const u8 = "test-model",
        allow: bool = false,
        resolutions: usize = 0,
        releases: usize = 0,
        proposals: usize = 0,
        evaluations: usize = 0,
        markdown_calls: usize = 0,
        cancel_target: ?[]const u8 = null,
        cancel_store: ?runs.RunStore = null,

        fn observe(_: ?*anyopaque, _: []const u8, _: u64, _: engine.Status, _: usize) void {}

        fn runMarkdown(context: ?*anyopaque, _: Allocator, _: Io, request: markdown.Request) engine.RuntimeError!engine.ActionOutcome {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.ActionDispatchFailed));
            fixture.markdown_calls += 1;
            if (!std.mem.eql(u8, request.prompt, "test task 42") or
                request.seats.len != 1 or !std.mem.eql(u8, request.seats[0], "test-seat"))
                return error.ActionDispatchFailed;
            if (!request.authority.allows(.{ .action = .@"fs:read", .resource = "fixture" }) or
                request.authority.allows(.{ .action = .@"fs:read", .resource = "foreign" }))
                return error.CapabilityOutsideGrant;
            return .{ .success = .{ .integer = 42 } };
        }

        fn scan(_: ?*anyopaque, allocator: Allocator, _: Io, _: registry.Source) registry.DiscoveryError!registry.SourceScan {
            const digest = crypto.Digest.standard.digest("test task") catch return error.Unknown;
            const wire = try std.fmt.allocPrint(allocator,
                \\{{"name":"fixture","description":"fixture","path":"/flows/fixture/flow.mdx",
                \\  "body":{{"_tag":"Markdown","path":"/flows/fixture/flow.mdx","contentDigest":"{s}"}},
                \\  "input":{{"_tag":"None"}},"output":{{"_tag":"None"}},"effects":{{}},"frontmatter":{{}},
                \\  "flows":[],"capabilities":[],"model":{{"_id":"Option","_tag":"None"}},
                \\  "placement":{{"_id":"Option","_tag":"None"}},"modelInvocable":true,
                \\  "provenance":{{"root":"/flows","source":"project"}}}}
            , .{&digest});
            const item = std.json.parseFromSliceLeaky(Json, allocator, wire, .{}) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.Unknown,
            };
            const entries = try allocator.alloc(Json, 1);
            entries[0] = item;
            return .{ .entries = entries };
        }

        fn read(context: ?*anyopaque, allocator: Allocator, _: Io, root: []const u8, path: []const u8, _: usize) registry.RegistryError![]u8 {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.BodyUnavailable));
            if (!std.mem.eql(u8, root, "/flows") or !std.mem.eql(u8, path, "/flows/fixture/flow.mdx")) return error.BodyUnavailable;
            return allocator.dupe(u8, fixture.chars);
        }

        fn render(context: ?*anyopaque, allocator: Allocator, _: Io, _: registry.Descriptor, body: []const u8, payload: Json) agent.AgentSessionError![]const u8 {
            if (payload != .integer) return error.InvalidLaunch;
            if (context) |opaque_context| {
                const fixture: *@This() = @ptrCast(@alignCast(opaque_context));
                if (fixture.cancel_target) |id| {
                    const store = fixture.cancel_store orelse return error.InvalidLaunch;
                    _ = try store.requestCancel(id, 4);
                }
            }
            return std.fmt.allocPrint(allocator, "{s} {d}", .{ body, payload.integer });
        }

        fn resolve(context: ?*anyopaque, _: Allocator, _: Io, _: []const u8, declared: []const u8, _: registry.Descriptor) agent.AgentSessionError!agent.Seat {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.SeatUnresolved));
            if (!std.mem.eql(u8, declared, "test-seat")) return error.SeatUnresolved;
            fixture.resolutions += 1;
            return .{
                .model_id = fixture.model,
                .context_window_tokens = 32000,
                .tools = fixture.tools,
                .author = .{ .context = context, .propose = propose },
                .evaluator = .{ .context = fixture, .run = evaluate },
                .release = .{ .context = context, .close = close },
            };
        }

        fn close(context: ?*anyopaque, _: Io) void {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return));
            fixture.releases += 1;
        }

        fn propose(context: ?*anyopaque, _: Allocator, _: Io, request: harness.Request) harness.HarnessError!harness.Proposal {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.AuthorUnavailable));
            fixture.proposals += 1;
            if (request.frame != 0 or !std.mem.eql(u8, request.task, "test task 42")) return error.InvalidState;
            return .{ .source_reply = "\x60\x60\x60zig\npub fn main() void {}\n\x60\x60\x60" };
        }

        fn evaluate(context: *const anyopaque, allocator: Allocator, _: Io, _: []const u8, frame: u32, script: runner.Script) runner.ScriptFailure!runner.OwnedOutcome {
            const fixture: *@This() = @ptrCast(@alignCast(@constCast(context)));
            fixture.evaluations += 1;
            if (frame != 0 or !std.mem.eql(u8, script.text, "pub fn main() void {}")) return error.ReplayDivergence;
            if (!fixture.allow) return error.ApprovalRequired;
            const arena = try allocator.create(std.heap.ArenaAllocator);
            arena.* = .init(allocator);
            return .{ .arena = arena, .value = .{ .done = .{ .integer = 42 } } };
        }

        fn now(_: ?*anyopaque, _: Io) i64 {
            return 4;
        }
    };

    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const backend: storage.FileStore = .{ .directory = tmp.dir, .digest = .standard };
    var tools = try catalog.Catalog.make(allocator, .standard, &.{});
    defer tools.deinit();
    var fixture: Fixture = .{ .tools = &tools };
    var registry_service = try registry.Registry.init(allocator, io, .standard, .{ .context = null, .scan = Fixture.scan }, .{ .context = &fixture, .read = Fixture.read }, &.{.{ .name = "project", .root = "/flows" }});
    defer registry_service.deinit();
    var view = try registry_service.view();
    defer view.deinit();
    const digest = (try (try view.get("fixture")).executionDigest(allocator, .standard)).?;
    const service: agent.AgentSession = .{
        .run_store = .{ .allocator = allocator, .io = io, .backend = backend.service(), .digest = .standard, .clock = .{ .context = null, .now_ms = Fixture.now } },
        .registry = &registry_service,
        .renderer = .{ .context = null, .render = Fixture.render },
        .seats = .{ .context = &fixture, .resolve = Fixture.resolve },
    };
    const request: agent.Launch = .{
        .run_id = "fixture-run",
        .plan_id = "fixture-plan",
        .flow = "fixture",
        .execution_digest = digest,
        .seat = "test-seat",
        .payload = .{ .integer = 42 },
        .limits = .{ .max_frames = 2, .total_ms = 900 },
    };
    const claim: agent.Claim = .{ .owner = .{ .host_id = "test", .pid = 3, .nonce = "owner" } };
    try std.testing.expectEqual(agent.Acceptance.accepted, try service.launch(request));
    try std.testing.expectEqual(agent.Acceptance.accepted, try service.launch(request));
    var changed = request;
    changed.payload = .{ .integer = 43 };
    try std.testing.expectError(error.EnvelopeMismatch, service.launch(changed));
    try std.testing.expectEqual(@as(usize, 1), fixture.resolutions);
    try std.testing.expectEqual(runs.RunStatus.pending, (try service.inspect(request.run_id)).status);
    const parked = try service.advance(request.run_id, claim);
    try std.testing.expectEqual(runs.RunStatus.suspended, parked.status);
    try std.testing.expectEqual(harness.ParkCode.approval, parked.wait.?);
    try std.testing.expectEqual(@as(u32, 0), parked.frame);
    try std.testing.expectEqual(parked, try service.advance(request.run_id, claim));
    try std.testing.expectError(error.InvalidWake, service.wake(request.run_id, claim, parked.revision, .timer));

    fixture.chars = "changed body";
    try std.testing.expectError(error.BodyUnavailable, service.wake(request.run_id, claim, parked.revision, .approval));
    fixture.chars = "test task";
    fixture.model = "changed-model";
    try std.testing.expectError(error.EnvelopeMismatch, service.wake(request.run_id, claim, parked.revision, .approval));
    fixture.model = "test-model";
    fixture.allow = true;
    const awakened = try service.wake(request.run_id, claim, parked.revision, .approval);
    try std.testing.expectEqual(runs.RunStatus.running, awakened.status);
    try std.testing.expectError(error.RevisionConflict, service.wake(request.run_id, claim, parked.revision, .approval));
    try std.testing.expectEqual(runs.RunStatus.completed, (try service.advance(request.run_id, claim)).status);
    const result = (try service.result(request.run_id)).?;
    defer result.deinit();
    try std.testing.expectEqual(@as(i64, 42), result.value.integer);
    try std.testing.expectEqual(@as(usize, 1), fixture.proposals);
    try std.testing.expectEqual(@as(usize, 2), fixture.evaluations);
    try std.testing.expectEqual(fixture.resolutions, fixture.releases);
    var owned: std.heap.ArenaAllocator = .init(allocator);
    defer owned.deinit();
    const arena = owned.allocator();
    const content = try crypto.Digest.standard.digest("test task");
    const metadata = try std.fmt.allocPrint(arena, "{{\"action\":\"fixture\",\"model\":\"test-seat\",\"promptDigest\":\"{s}\"}}", .{&content});
    const material = try std.json.parseFromSliceLeaky(Json, arena, metadata, .{});
    var approved = try graph.compile(allocator, .standard, .{
        .plan_id = "native-fixture-plan",
        .flow = "fixture",
        .nodes = &.{.{ .id = "fixture", .material = .{ .body = material } }},
    });
    defer approved.deinit();
    var scoped = try capability.CapabilitySet.fromPatterns(allocator, &.{try capability.parsePattern("fs:read:fixture")});
    defer scoped.deinit();
    var action: markdown.Action = .{
        .registry = &registry_service,
        .store = service.run_store,
        .renderer = .{ .context = &fixture, .render = Fixture.render },
        .executor = .{ .context = &fixture, .run = Fixture.runMarkdown },
    };
    var random = std.Random.DefaultPrng.init(1234);
    const runtime: claimed.ClaimedRuntime = .{
        .run_store = service.run_store,
        .actions = action.service(),
        .observer = .{ .context = null, .transition = Fixture.observe },
        .random = random.random(),
        .policy = .{ .initial_ms = 1, .factor = 2, .max_ms = 10, .max_attempts = 2 },
        .authority = &scoped,
    };
    var reviewed: runs.Launch = .{ .sequence = 2, .review = .{
        .planId = "native-fixture-plan",
        .planDigest = "fixture-review",
        .executionDigest = &digest,
    } };
    const claimed_id: claimed.Claim = .{ .owner = claim.owner };
    _ = try runtime.admitLaunched("native-markdown", approved, request.payload, reviewed, null);
    try std.testing.expectEqual(.completed, try runtime.advance("native-markdown", approved, claimed_id));
    try std.testing.expectEqual(@as(usize, 1), fixture.markdown_calls);
    reviewed.sequence += 1;
    _ = try runtime.admitLaunched("changed-markdown", approved, request.payload, reviewed, null);
    fixture.chars = "Changed fixture source";
    try std.testing.expectError(error.ExecutionIdentityConflict, runtime.advance("changed-markdown", approved, claimed_id));
    reviewed.sequence += 1;
    _ = try runtime.admitLaunched("cancel-markdown", approved, request.payload, reviewed, null);
    fixture.chars = "test task";
    fixture.cancel_store = service.run_store;
    fixture.cancel_target = "cancel-markdown";
    try std.testing.expectError(error.RevisionConflict, runtime.advance("cancel-markdown", approved, claimed_id));
    try std.testing.expectEqual(.cancelled, try runtime.advance("cancel-markdown", approved, claimed_id));
    try std.testing.expectEqual(@as(usize, 1), fixture.markdown_calls);
}
