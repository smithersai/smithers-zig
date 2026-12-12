//! Cross-connection SQLite conformance for native alert receipts.
const std = @import("std");
const db = @import("../database.zig");
const journal = @import("../journal.zig");
const model = @import("model.zig");
const policy = @import("alert_policy.zig");
const probe = @import("alert_probe.zig");
const alerts = @import("alert_runtime.zig");
const sink_model = @import("alert_sink.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const run = "alert-owner";

pub fn verify(allocator: Allocator, io: Io, first: *db.DurableWriter, second: *db.DurableWriter, queue: model.NotificationQueue) !void {
    const Fixture = struct {
        count: usize = 0,
        at: i64 = 0,

        fn clock(context: ?*anyopaque, _: Io) i64 {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            return fixture.at;
        }

        fn deliver(context: ?*anyopaque, _: Allocator, _: Io, _: []const u8, _: policy.Alert) sink_model.Error!sink_model.Result {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            fixture.count += 1;
            return .delivered;
        }

        fn owner(_: ?*anyopaque, _: *db.Transaction, _: journal.RunId, _: journal.OwnerId) db.DatabaseError!bool {
            return false;
        }
    };
    const consensus: @FieldType(journal.SqliteStore, "consensus") = .{ .context = null, .guard = Fixture.owner };
    var writer: journal.SqliteStore = .{ .writer = first, .consensus = consensus };
    defer writer.deinit() catch |err| std.log.err("close alert conformance journal: {t}", .{err});
    var reader: journal.SqliteStore = .{ .writer = second, .consensus = consensus };
    defer reader.deinit() catch |err| std.log.err("close peer alert conformance journal: {t}", .{err});
    const log: journal.Journal = .{ .io = io, .store = writer.service(), .redactor = .structural, .digest = .standard };
    const peer: journal.Journal = .{ .io = io, .store = reader.service(), .redactor = .structural, .digest = .standard };
    try probe.report(log, allocator, .{ .run_id = run, .probe = "disk.*", .state = .failing, .summary = "fixture is behind" }, null);
    var opening = try peer.entries(allocator, .{ .run_id = run, .limit = 1 });
    defer opening.deinit();
    try std.testing.expectEqual(@as(usize, 1), opening.entries.len);
    var fixture: Fixture = .{ .at = @intCast(opening.entries[0].emitted_at_ms) };
    var owner: std.heap.ArenaAllocator = .init(allocator);
    defer owner.deinit();
    const arena = owner.allocator();
    var rules: @FieldType(policy.Policy, "rules") = .{};
    try rules.put(arena, "disk.*", .{ .after_ms = 0 });
    const runtime: alerts.Runtime = .{
        .rules = try probe.probes(arena, rules),
        .journal = log,
        .queue = queue,
        .clock = .{ .context = &fixture, .now_ms = Fixture.clock },
        .sink = .{ .context = &fixture, .deliver = Fixture.deliver },
    };
    var waiting = try runtime.standing(allocator, run, null);
    defer waiting.deinit();
    try std.testing.expectEqual(@as(usize, 1), waiting.items.len);
    const id = waiting.items[0].alert_id;
    var noise: std.json.ObjectMap = .{};
    try noise.put(arena, "alertId", .{ .string = id });
    _ = try peer.emitDurableUnfenced(allocator, .{
        .run_id = run,
        .source_id = "other-producer",
        .source_seq = 0,
        .event_type = policy.delivered_event_type,
        .payload = .{ .object = noise },
    });
    var delivered = try runtime.tick(allocator, run, null);
    defer delivered.deinit();
    try std.testing.expectEqual(@as(usize, 1), delivered.delivered.len);
    try std.testing.expectEqual(@as(usize, 1), fixture.count);
    var pending = try queue.pending(allocator, run);
    defer pending.deinit();
    try std.testing.expectEqual(@as(usize, 1), pending.notifications.len);
    try std.testing.expectEqualStrings(id, pending.notifications[0].id);
    var restarted = runtime;
    restarted.journal = peer;
    var replay = try restarted.tick(allocator, run, null);
    defer replay.deinit();
    try std.testing.expectEqual(@as(usize, 1), replay.suppressed.len);
    try std.testing.expectEqual(@as(usize, 1), fixture.count);
    try std.testing.expect(try restarted.acknowledge(allocator, run, id, "operator", null));
    var done = try runtime.standing(allocator, run, null);
    defer done.deinit();
    try std.testing.expectEqual(.acknowledged, done.items[0].state);
    try std.testing.expectEqualStrings("operator", done.items[0].acknowledged_by.?);
}
