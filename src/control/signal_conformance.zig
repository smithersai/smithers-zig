//! Checks native signal admission, binding and outcome replay on migrated SQLite.
const std = @import("std");
const database = @import("../database.zig");
const journal = @import("../journal.zig");
const json = @import("../rpc/json.zig");
const runs = @import("../run_store.zig");
const signal = @import("signal.zig");
const protocol = @import("protocol.zig");

pub fn verify(allocator: std.mem.Allocator, io: std.Io, store: runs.RunStore, history: *journal.SqliteStore) !void {
    const Fixture = struct {
        fn sabotage(_: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
            _ = try tx.execute(
                "CREATE TRIGGER fail_signal BEFORE INSERT ON flows_journal_events WHEN NEW.event_type='control.signal.admitted' " ++
                    "BEGIN SELECT RAISE(ABORT,'fixture'); END",
                &.{},
                null,
            );
        }

        fn repair(_: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
            _ = try tx.execute("DROP TRIGGER fail_signal", &.{}, null);
        }
    };
    var owned: std.heap.ArenaAllocator = .init(allocator);
    defer owned.deinit();
    const scratch = owned.allocator();
    const run_id = "signal-fixture";
    const access: protocol.Access = .{ .principal = .{ .actor = .{ .id = "local", .kind = "operator" }, .stamped_at = 0 } };
    try store.createLaunched(run_id, "{\"flowName\":\"fixture\"}", .{ .sequence = 101, .actor = access.principal.actor });
    const service: signal.SqliteService = .{ .store = store, .history = history, .redactor = .structural };
    const port = service.service();
    const inbox: signal.Inbox = .{ .writer = history.writer };
    const legacy = try inbox.pending(scratch, 0, 10);
    try std.testing.expectEqual(@as(usize, 1), legacy.commands.len);
    try std.testing.expect(legacy.commands[0].principal == null);
    const after = legacy.commands[0].sequence;
    const input = try signal.Input.decode(try std.json.parseFromSliceLeaky(json.Json, scratch,
        \\{"runId":"signal-fixture","signal":{"name":"fixtureReady","payload":{"principal":"meaningful"}},
        \\"idempotencyKey":"signal-once","principal":{"id":"forged","kind":"operator","stampedAt":0}}
    , .{}));
    var hidden = access;
    hidden.principal.actor.kind = "user";
    try std.testing.expect((try port.submit(port.context, scratch, io, hidden, input)).fail == .RunNotFound);
    hidden.principal.actor = .{ .id = "loopback", .kind = "anonymous" };
    hidden.sees_all_runs = true;
    try std.testing.expect((try port.submit(port.context, scratch, io, hidden, input)).fail == .Unauthorized);

    try history.writer.write(.{ .context = null, .run = Fixture.sabotage });
    try std.testing.expect((try port.submit(port.context, scratch, io, access, input)).fail == .PersistenceError);
    try std.testing.expectEqual(@as(usize, 0), (try inbox.pending(scratch, after, 10)).commands.len);
    try history.writer.write(.{ .context = null, .run = Fixture.repair });
    const accepted = (try port.submit(port.context, scratch, io, access, input)).receipt.object;
    try std.testing.expectEqualStrings("Accepted", try json.field(accepted, "_tag"));
    const first = (try inbox.pending(scratch, after, 1)).commands[0];
    try std.testing.expectEqualStrings(run_id, try json.field(accepted, "runId"));
    try std.testing.expectEqualStrings("signal:actor:0829c72cd461579d030ed810aa336096662df97ca838cbc236e14f19b90445dd:signal-once", first.id);
    try std.testing.expectEqualStrings("local", first.principal.?.actor.id);
    try std.testing.expectEqualStrings("operator", first.principal.?.actor.kind);
    try std.testing.expect(first.principal.?.stamped_at > 0);
    try std.testing.expectEqualStrings("meaningful", try json.field(first.signal.payload.object, "principal"));
    var changed = input;
    changed.signal.payload = try std.json.parseFromSliceLeaky(json.Json, scratch, "{\"principal\":\"changed\"}", .{});
    try std.testing.expectEqualStrings("Conflict", try json.field((try port.submit(port.context, scratch, io, access, changed)).receipt.object, "_tag"));

    changed.key = "signal-second";
    try std.testing.expectEqualStrings("Accepted", try json.field((try port.submit(port.context, scratch, io, access, changed)).receipt.object, "_tag"));
    const page = try inbox.pending(scratch, after, 1);
    try std.testing.expectEqual(first.sequence, page.next.?);
    const second_page = try inbox.pending(scratch, page.next.?, 1);
    try std.testing.expectEqual(@as(usize, 1), second_page.commands.len);
    const second = second_page.commands[0];
    try std.testing.expect(second_page.next == null);

    try std.testing.expectEqualStrings("token-fixture", (try inbox.bind(scratch, first.id, "token-fixture")).?);
    try std.testing.expectEqualStrings("token-fixture", (try inbox.bind(scratch, first.id, "different-token")).?);
    try std.testing.expect((try inbox.bind(scratch, second.id, "token-fixture")) == null);
    try std.testing.expect(!try inbox.settle(first.id, .{ .delivered = "wrong-token" }));
    try std.testing.expect(try inbox.settle(first.id, .{ .delivered = "token-fixture" }));
    try std.testing.expect(!try inbox.settle(first.id, .unauthorized));
    try std.testing.expectEqual(.delivered, (try inbox.read(scratch, first.id)).?.state);
    try std.testing.expectEqualStrings("AlreadyApplied", try json.field((try port.submit(port.context, scratch, io, access, input)).receipt.object, "_tag"));
    try std.testing.expect(try inbox.settle(second.id, .no_match));
    const fault = (try port.submit(port.context, scratch, io, access, changed)).fail.NoMatchingWait;
    try std.testing.expectEqualStrings("fixtureReady", fault.waitName);

    const log: journal.Journal = .{ .io = io, .store = history.service(), .digest = .standard, .redactor = .structural };
    var journal_rows = try log.entries(allocator, .{ .run_id = run_id, .limit = 10 });
    defer journal_rows.deinit();
    try std.testing.expectEqual(@as(usize, 2), journal_rows.entries.len);
    for (journal_rows.entries) |entry| {
        try std.testing.expectEqualStrings("control.signal.admitted", entry.event_type);
        const meta = (try std.json.parseFromSliceLeaky(json.Json, scratch, entry.payload_json, .{})).object;
        try std.testing.expect(!meta.contains("payload") and !meta.contains("principal"));
    }
}
