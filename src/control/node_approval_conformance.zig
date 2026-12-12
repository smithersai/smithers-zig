//! Real SQLite approval, refusal, and resume-delegation replay.
const std = @import("std");
const approval = @import("plan_approval.zig");
const authority = @import("approval_authority.zig");
const database = @import("../database.zig");
const journal = @import("../journal.zig");
const json = @import("../rpc/json.zig");
const protocol = @import("protocol.zig");
const resume_run = @import("resume.zig");
const runs = @import("../run_store.zig");

const Fixture = struct {
    io: std.Io,
    arena: std.mem.Allocator,
    store: *const approval.SqliteService,
    target: authority.NodeTarget,
    result: ?approval.SqliteService.Registration = null,
    pin: ?[]const u8 = "drifted",

    fn register(context: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
        fixture.result = try fixture.store.registerNode(tx, fixture.arena, fixture.io, fixture.target);
    }

    fn current(context: ?*anyopaque, _: std.mem.Allocator, _: std.Io, flow: []const u8) resume_run.Error!?[]const u8 {
        if (!std.mem.eql(u8, flow, "approved-node-flow")) return null;
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return null));
        return fixture.pin;
    }

    fn matches(_: ?*anyopaque, _: std.mem.Allocator, io: std.Io, waiting: runs.Waiting, target: authority.NodeTarget) authority.Error!bool {
        try io.checkCancel();
        return std.mem.eql(u8, waiting.request orelse return false, target.request_id) and
            std.mem.eql(u8, waiting.token orelse return false, target.digest);
    }

    fn sabotage(_: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
        _ = try tx.execute("CREATE TRIGGER reject_approval_resume BEFORE INSERT ON flows_journal_events " ++
            "WHEN NEW.event_type='control.run.resumed' BEGIN SELECT RAISE(ABORT,'fixture'); END", &.{}, null);
    }

    fn repair(_: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
        _ = try tx.execute("DROP TRIGGER reject_approval_resume", &.{}, null);
    }
};

pub fn verify(allocator: std.mem.Allocator, io: std.Io, store: runs.RunStore, history: *journal.SqliteStore) !void {
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const id = "node-approval-fixture";
    const pin = "enrolled-fixture";
    const person: protocol.Actor = .{ .kind = "user", .id = "node-reviewer" };
    const launcher: protocol.Actor = .{ .kind = "user", .id = "node-launcher" };
    const owner: runs.OwnerId = .{ .host_id = "fixture", .pid = 42, .nonce = "node-owner" };
    const review: runs.LaunchReview = .{ .planId = "node-plan", .planDigest = "node-plan-digest", .executionDigest = pin };
    const state = "{\"flowName\":\"approved-node-flow\"}";
    const request = "verify-package";
    const digest = "exact-wait-attempt";
    try store.createLaunched(id, state, .{ .sequence = 203, .actor = launcher, .review = review });
    try std.testing.expectEqual(.activated, try store.claimAndOwn(id, .{}, owner, 200, null));
    try std.testing.expectEqual(.transitioned, try store.parkOwned(id, owner, null, .any, .{
        .reason = "approval",
        .request = request,
        .token = digest,
    }));

    var policy = try authority.Policy.init(allocator, &.{.{
        .principal = person,
        .scopes = &.{.run},
        .targets = &.{.Node},
        .flow_id = "approved-node-flow",
        .wait_name = request,
    }}, null);
    defer policy.deinit();
    var fixture: Fixture = undefined;
    const decisions: approval.SqliteService = .{
        .history = history,
        .policy = policy.service(),
        .clock = store.clock,
        .digest = .standard,
        .redactor = .structural,
        .node = .{
            .store = store,
            .pins = .{ .context = &fixture, .current = Fixture.current },
            .matches = Fixture.matches,
        },
    };
    const port = decisions.service();
    const payload = try protocol.objectFrom(arena, .{
        .target = .{
            ._tag = "Node",
            .runId = id,
            .requestId = request,
            .digest = digest,
            .envelope = .{ .capabilities = [_][]const u8{}, .flows = [_][]const u8{}, .budget = @as(json.Json, .{ .object = .empty }) },
        },
        .scope = "run",
        .idempotencyKey = "node-decision-fixture",
        .principal = .{ .kind = "operator", .id = "spoofed" },
    });
    const vote = try approval.Input.decode(arena, payload, .{ .actor = person, .stamped_at = 1 }, .denied);
    fixture = .{ .io = io, .arena = arena, .store = &decisions, .target = vote.request.target.Node };
    const invoke: database.Body = .{ .run = Fixture.register, .context = &fixture };
    fixture.target.digest = "wrong-attempt";
    try history.writer.write(invoke);
    try std.testing.expect(fixture.result.?.fail == .NoMatchingWait);
    fixture.target = vote.request.target.Node;
    try history.writer.write(invoke);
    try std.testing.expect(fixture.result.? == .pending);

    var unknown = vote;
    unknown.request.principal.actor = launcher;
    try std.testing.expect((try port.decide(port.context, arena, io, unknown)).fail == .Unauthorized);
    try std.testing.expect((try port.decide(port.context, arena, io, vote)).fail == .CodeDrift);
    fixture.pin = pin;
    var changed = vote;
    changed.request.target.Node.digest = "wrong-attempt";
    try std.testing.expect((try port.decide(port.context, arena, io, changed)).fail == .PlanDigestMismatch);

    const inbox: resume_run.Inbox = .{ .writer = history.writer };
    const previous = try inbox.pending(arena, 0, 100);
    const after = if (previous.len == 0) 0 else previous[previous.len - 1].sequence;
    const log: journal.Journal = .{ .io = io, .store = history.service(), .digest = .standard, .redactor = .structural };
    try history.writer.write(.{ .context = null, .run = Fixture.sabotage });
    try std.testing.expect((try port.decide(port.context, arena, io, vote)).fail == .PersistenceError);
    try history.writer.write(invoke);
    try std.testing.expect(fixture.result.? == .pending);
    try std.testing.expectEqual(@as(usize, 0), (try inbox.pending(arena, after, 100)).len);
    var empty = try log.entries(allocator, .{ .run_id = id, .limit = 10 });
    defer empty.deinit();
    try std.testing.expectEqual(@as(usize, 0), empty.entries.len);
    try history.writer.write(.{ .context = null, .run = Fixture.repair });

    const receipt = (try port.decide(port.context, arena, io, vote)).receipt.object;
    try std.testing.expectEqualStrings("Accepted", try json.field(receipt, "_tag"));
    try std.testing.expectEqualStrings(id, try json.field(receipt, "runId"));
    try std.testing.expectEqualStrings("AlreadyApplied", try json.field((try port.decide(port.context, arena, io, vote)).receipt.object, "_tag"));
    try std.testing.expect((try port.decide(port.context, arena, io, unknown)).fail == .Unauthorized);
    const delegated = try inbox.pending(arena, after, 10);
    try std.testing.expectEqual(@as(usize, 1), delegated.len);
    try std.testing.expectEqualStrings(id, delegated[0].run_id);
    try std.testing.expect(delegated[0].consent == null);
    var parked = try store.get(id);
    defer parked.deinit();
    try std.testing.expectEqual(.suspended, parked.row().snapshot.status);
    try std.testing.expectEqualStrings(digest, parked.row().waiting.?.token.?);
    var events = try log.entries(allocator, .{ .run_id = id, .limit = 10 });
    defer events.deinit();
    try std.testing.expectEqual(@as(usize, 2), events.entries.len);
    try std.testing.expectEqualStrings("control.approval.denied", events.entries[0].event_type);
    try std.testing.expectEqualStrings("control.run.resumed", events.entries[1].event_type);
    try history.writer.write(invoke);
    const answer = fixture.result.?.resolved.object;
    try std.testing.expectEqualStrings("Denied", try json.field(answer, "_tag"));
    try std.testing.expect(answer.get("scope") == null);
    try std.testing.expectEqualStrings(person.id, try json.field(answer.get("decisionPrincipal").?.object, "id"));

    try std.testing.expect(try inbox.clear(id, delegated[0].sequence));
    try std.testing.expectEqual(.activated, try store.claimAndOwn(id, parked.row().snapshot, owner, 200, null));
    try std.testing.expectEqual(.transitioned, try store.transitionOwned(id, owner, .completed, null, .any));
    try std.testing.expectEqualStrings("Terminal", try json.field((try port.decide(port.context, arena, io, vote)).receipt.object, "_tag"));
}
