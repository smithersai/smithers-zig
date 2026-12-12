//! A migrated resume delegation preserves explicit consent and code identity.
const std = @import("std");
const database = @import("../database.zig");
const journal = @import("../journal.zig");
const json = @import("../rpc/json.zig");
const resume_run = @import("resume.zig");
const runs = @import("../run_store.zig");
const protocol = @import("protocol.zig");

pub fn verify(allocator: std.mem.Allocator, io: std.Io, store: runs.RunStore, history: *journal.SqliteStore) !void {
    const Fixture = struct {
        pinned: ?[]const u8 = null,

        fn pin(context: ?*anyopaque, _: std.mem.Allocator, _: std.Io, flow: []const u8) (resume_run.Error || error{RegistryUnavailable})!?[]const u8 {
            const fixture: *const @This() = @ptrCast(@alignCast(context orelse return error.RegistryUnavailable));
            if (!std.mem.eql(u8, flow, "resume-flow")) return null;
            return fixture.pinned;
        }

        fn sabotage(_: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
            _ = try tx.execute("CREATE TRIGGER fail_resume BEFORE INSERT ON control_run_resumes " ++
                "BEGIN SELECT RAISE(ABORT,'fixture'); END", &.{}, null);
        }

        fn repair(_: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
            _ = try tx.execute("DROP TRIGGER fail_resume", &.{}, null);
        }
    };
    var fixture: Fixture = .{ .pinned = "changed-fixture" };
    var owned: std.heap.ArenaAllocator = .init(allocator);
    defer owned.deinit();
    const arena = owned.allocator();
    const id = "resume-fixture";
    const original = "pinned-fixture";
    const actor: protocol.Actor = .{ .id = "local", .kind = "operator" };
    const access: protocol.Access = .{ .principal = .{ .actor = actor, .stamped_at = 1 } };
    const state = "{\"flowName\":\"resume-flow\"}";
    const review: runs.LaunchReview = .{ .planId = "planned-fixture", .planDigest = "approved-fixture", .executionDigest = original };
    try store.createLaunched(id, state, .{ .sequence = 150, .actor = actor, .review = review });
    const boot: resume_run.SqliteService = .{
        .history = history,
        .store = store,
        .pins = .{ .context = &fixture, .current = Fixture.pin },
        .redactor = .structural,
    };
    const port = boot.service();
    const inbox: resume_run.Inbox = .{ .writer = history.writer };
    const input: resume_run.Input = .{ .id = id, .key = "explicit-fixture", .reason = "resume fixture" };
    var foreign = access;
    foreign.principal.actor.kind = "agent";
    try std.testing.expect((try port.request(port.context, arena, io, foreign, input)).fail == .RunNotFound);
    const drift = (try port.request(port.context, arena, io, access, input)).fail.CodeDrift;
    try std.testing.expectEqualStrings("resume-flow", drift.flowId);
    try std.testing.expectEqualStrings(original, drift.recorded);
    try std.testing.expectEqualStrings("changed-fixture", drift.current.?);
    var adopt = input;
    adopt.allow_code_drift = true;
    try std.testing.expect((try port.request(port.context, arena, io, access, adopt)).fail == .Unavailable);
    try std.testing.expectEqual(@as(usize, 0), (try inbox.pending(arena, 0, 10)).len);

    fixture.pinned = original;
    try history.writer.write(.{ .context = null, .run = Fixture.sabotage });
    try std.testing.expect((try port.request(port.context, arena, io, access, input)).fail == .PersistenceError);
    try std.testing.expectEqual(@as(usize, 0), (try inbox.pending(arena, 0, 10)).len);
    const log: journal.Journal = .{ .io = io, .store = history.service(), .digest = .standard, .redactor = .structural };
    var before = try log.entries(allocator, .{ .run_id = id, .limit = 10 });
    defer before.deinit();
    try std.testing.expectEqual(@as(usize, 0), before.entries.len);
    try history.writer.write(.{ .context = null, .run = Fixture.repair });

    const accepted = (try port.request(port.context, arena, io, access, input)).receipt.object;
    try std.testing.expectEqualStrings("Accepted", try json.field(accepted, "_tag"));
    const first = (try inbox.pending(arena, 0, 1))[0];
    try std.testing.expectEqual(@as(u64, 1), first.sequence);
    try std.testing.expectEqual(@as(?u64, 0), first.consent);
    const repeated = (try port.request(port.context, arena, io, access, input)).receipt.object;
    try std.testing.expectEqualStrings("AlreadyApplied", try json.field(repeated, "_tag"));

    var monitor = access;
    monitor.sees_all_runs = true;
    monitor.principal.actor = .{ .id = "background-fixture", .kind = "monitor" };
    var background = input;
    background.key = "background-fixture";
    background.reason = null;
    try std.testing.expectEqualStrings("Accepted", try json.field((try port.request(port.context, arena, io, monitor, background)).receipt.object, "_tag"));
    const second = (try inbox.pending(arena, first.sequence, 1))[0];
    try std.testing.expectEqual(@as(u64, 2), second.sequence);
    try std.testing.expectEqual(first.consent, second.consent);
    try std.testing.expect(!try inbox.clear(id, first.sequence));
    try std.testing.expect(try inbox.clear(id, second.sequence));
    try std.testing.expectEqual(@as(usize, 0), (try inbox.pending(arena, 0, 10)).len);

    const owner: runs.OwnerId = .{ .host_id = "fixture", .pid = 8, .nonce = "resume-owner" };
    try std.testing.expectEqual(.activated, try store.claimAndOwn(id, .{}, owner, 200, null));
    try std.testing.expectEqual(.transitioned, try store.transitionOwned(id, owner, .completed, null, .any));
    const terminal = (try port.request(port.context, arena, io, access, input)).receipt.object;
    try std.testing.expectEqualStrings("Terminal", try json.field(terminal, "_tag"));

    try store.createLaunched("released-run", state, .{ .sequence = 151, .actor = actor, .review = review });
    try std.testing.expectEqual(.activated, try store.claimAndOwn("released-run", .{}, owner, 200, null));
    try std.testing.expectEqual(.transitioned, try store.parkOwned("released-run", owner, null, .any, .{ .reason = "released" }));
    background.id = "released-run";
    background.key = "released-fixture";
    try std.testing.expect((try port.request(port.context, arena, io, monitor, background)).fail == .ClaimLost);
}
