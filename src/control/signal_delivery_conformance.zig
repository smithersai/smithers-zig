//! SQLite wake and inbox outcome are covered by a single rollback boundary.
const std = @import("std");
const claimed = @import("../claimed_runtime.zig");
const database = @import("../database.zig");
const deferred = @import("../durable_deferred.zig");
const engine = @import("../engine.zig");
const journal = @import("../journal.zig");
const json = @import("../rpc/json.zig");
const plan = @import("../plan.zig");
const runs = @import("../run_store.zig");
const protocol = @import("protocol.zig");
const signal = @import("signal.zig");
const delivery = @import("signal_delivery.zig");

pub fn verify(allocator: std.mem.Allocator, io: std.Io, store: runs.RunStore, history: *journal.SqliteStore) !void {
    const Fixture = struct {
        token: []const u8 = "",
        reason: []const u8 = "event",
        calls: usize = 0,
        observed_malformed: usize = 0,
        observed_pending: usize = 0,

        fn action(context: ?*anyopaque, _: std.mem.Allocator, _: std.Io, step: engine.ActionRequest) engine.RuntimeError!engine.ActionOutcome {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.ActionDispatchFailed));
            fixture.calls += 1;
            const value = step.resume_value orelse return .{ .park = .{ .reason = fixture.reason, .token = fixture.token } };
            if (value != .integer or value.integer != 18) return error.ActionDispatchFailed;
            return .{ .success = value };
        }

        fn transition(_: ?*anyopaque, _: []const u8, _: u64, _: engine.Status, _: usize) void {}

        fn sabotage(_: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
            _ = try tx.execute("CREATE TRIGGER fail_wake BEFORE UPDATE OF state ON control_signal_commands " ++
                "WHEN NEW.state='delivered' BEGIN SELECT RAISE(ABORT,'fixture'); END", &.{}, null);
        }

        fn repair(_: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
            _ = try tx.execute("DROP TRIGGER fail_wake", &.{}, null);
        }

        fn malformed(_: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
            _ = try tx.execute(
                "INSERT INTO control_signal_commands(command_id,run_id,payload_json) VALUES ('bad-fixture','concrete-human','{}')",
                &.{},
                null,
            );
        }

        fn record(context: ?*anyopaque, _: u64, observation: delivery.Observation) void {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            if (observation == .outcome) switch (observation.outcome) {
                .malformed => fixture.observed_malformed += 1,
                .pending => fixture.observed_pending += 1,
                else => {},
            };
        }
    };
    const run = "concrete-event";
    const human = "concrete-human";
    const flow = "signal-demo";
    const claim: claimed.Claim = .{ .owner = .{ .host_id = "signal-host", .pid = 10, .nonce = "signal-fence" } };
    const actor: protocol.Actor = .{ .id = "local", .kind = "operator" };
    const access: protocol.Access = .{ .principal = .{ .actor = actor, .stamped_at = 1 }, .sees_all_runs = true };
    var owned: std.heap.ArenaAllocator = .init(allocator);
    defer owned.deinit();
    const scratch = owned.allocator();
    var fixture: Fixture = .{};
    var random = std.Random.DefaultPrng.init(783);
    const runtime: claimed.ClaimedRuntime = .{
        .run_store = store,
        .actions = .{ .context = &fixture, .run = Fixture.action },
        .observer = .{ .context = null, .transition = Fixture.transition },
        .random = random.random(),
        .policy = .{ .initial_ms = 1, .factor = 2, .max_ms = 10, .max_attempts = 3 },
    };
    var graph = try plan.compile(allocator, .standard, .{
        .plan_id = "wait-fixture",
        .flow = flow,
        .nodes = &.{.{ .id = "waiting", .material = .{ .body = .null } }},
    });
    defer graph.deinit();
    const binding: delivery.Binding = .{
        .driver = .{ .writer = history.writer, .runtime = runtime, .approval = .local },
        .claim = claim,
    };
    const service: signal.SqliteService = .{
        .store = store,
        .history = history,
        .redactor = .structural,
        .delivery = binding.service(),
    };
    const port = service.service();
    const inbox: signal.Inbox = .{ .writer = history.writer };
    const token: deferred.Address = .{ .flow_name = flow, .execution_id = run, .deferred_name = "WaitFor/ready#2" };
    fixture.token = try token.encode(scratch);
    _ = try runtime.admitLaunched(run, graph, .null, .{ .sequence = 120, .actor = actor }, null);
    const input: signal.Input = .{ .run_id = run, .key = "concrete-signal", .signal = .{ .name = "ready", .payload = .{ .integer = 18 } } };
    const accepted = (try port.submit(port.context, scratch, io, access, input)).receipt.object;
    try std.testing.expectEqualStrings("Accepted", try json.field(accepted, "_tag"));
    try std.testing.expectEqual(.suspended, try runtime.advance(run, graph, claim));

    const pending = try inbox.pending(scratch, 0, 10);
    var command_id: ?[]const u8 = null;
    for (pending.commands) |command| if (std.mem.eql(u8, command.run_id, run)) {
        try std.testing.expect(command.token == null);
        command_id = command.id;
    };
    const id = command_id orelse return error.MissingFixture;
    try history.writer.write(.{ .context = null, .run = Fixture.sabotage });
    try std.testing.expect((try port.submit(port.context, scratch, io, access, input)).fail == .PersistenceError);
    try std.testing.expect((try inbox.read(scratch, id)).?.token == null);
    try std.testing.expect(!try delivery.verifiesDelivery(history.writer, scratch, io, run, fixture.token, input.signal));
    var held = try store.get(run);
    defer held.deinit();
    try std.testing.expectEqual(.suspended, held.row().snapshot.status);
    try std.testing.expectEqualStrings(fixture.token, held.row().waiting.?.token.?);
    try std.testing.expectEqual(@as(usize, 1), fixture.calls);
    try history.writer.write(.{ .context = null, .run = Fixture.repair });
    const retried = (try port.submit(port.context, scratch, io, access, input)).receipt.object;
    try std.testing.expectEqualStrings("AlreadyApplied", try json.field(retried, "_tag"));
    const delivered = (try inbox.read(scratch, id)).?;
    try std.testing.expectEqual(.delivered, delivered.state);
    try std.testing.expectEqualStrings(fixture.token, delivered.token.?);
    try std.testing.expect(try delivery.verifiesDelivery(history.writer, scratch, io, run, fixture.token, input.signal));
    try std.testing.expect(!try delivery.verifiesDelivery(history.writer, scratch, io, human, fixture.token, input.signal));
    try std.testing.expect(!try delivery.verifiesDelivery(history.writer, scratch, io, run, fixture.token, .{
        .name = input.signal.name,
        .payload = .{ .integer = 19 },
    }));
    try std.testing.expectEqual(.delivered, try binding.driver.deliver(allocator, io, id, claim));
    try std.testing.expectEqual(@as(usize, 1), fixture.calls);
    try std.testing.expectEqual(.completed, try runtime.advance(run, graph, claim));
    try std.testing.expectEqual(@as(usize, 2), fixture.calls);

    fixture.reason = "approval";
    fixture.token = try (deferred.Address{ .flow_name = flow, .execution_id = human, .deferred_name = "WaitFor/ready" }).encode(scratch);
    _ = try runtime.admitLaunched(human, graph, .null, .{ .sequence = 121, .actor = actor }, null);
    try std.testing.expectEqual(.suspended, try runtime.advance(human, graph, claim));
    var denied = access;
    denied.principal.actor = .{ .id = "different-fixture", .kind = "operator" };
    var answer = input;
    answer.run_id = human;
    answer.key = "human-denied";
    try std.testing.expect((try port.submit(port.context, scratch, io, denied, answer)).fail == .Unauthorized);
    var still_held = try store.get(human);
    defer still_held.deinit();
    try std.testing.expectEqual(.suspended, still_held.row().snapshot.status);
    try std.testing.expectEqualStrings(fixture.token, still_held.row().waiting.?.token.?);
    answer.key = "human-allowed";
    const permission = (try port.submit(port.context, scratch, io, access, answer)).receipt.object;
    try std.testing.expectEqualStrings("Accepted", try json.field(permission, "_tag"));
    try std.testing.expectEqual(.completed, try runtime.advance(human, graph, claim));

    const old = try inbox.pendingKeys(scratch, 0, 100);
    try std.testing.expectEqual(@as(usize, 1), old.len);
    try history.writer.write(.{ .context = null, .run = Fixture.malformed });
    const observer: delivery.Observer = .{ .context = &fixture, .record = Fixture.record };
    const first_page = try binding.driver.sweep(allocator, io, claim, old[0].sequence, 1, observer);
    try std.testing.expectEqual(@as(usize, 1), first_page.observed);
    try std.testing.expectEqual(@as(usize, 1), fixture.observed_malformed);
    const wrap = try binding.driver.sweep(allocator, io, claim, first_page.after, 1, observer);
    try std.testing.expectEqual(old[0].sequence, wrap.after);
    try std.testing.expectEqual(@as(usize, 1), fixture.observed_pending);
    try std.testing.expectEqual(@as(usize, 0), (try inbox.pendingKeys(scratch, wrap.after, 100)).len);
}
