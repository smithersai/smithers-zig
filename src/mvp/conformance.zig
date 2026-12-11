//! Hosted v2 protocol and SQLite conformance derived from the pinned PinsShard fixtures.
const std = @import("std");
const db = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");
const pin = @import("pins_shard.zig");
const protocol = @import("shard_protocol.zig");
const json = @import("../rpc/json.zig");

const shard_id = "person:person-1";
const owner = "person:person-1/device-a";
const source_first =
    \\{"version":2,"shard":"person:person-1","epoch":0,"command":{"key":["person:person-1/device-a","pin-1"],"stream":"person:person-1","payload":{"_tag":"SetPin","conversationId":"11111111-1111-4111-8111-111111111111","personId":"person-1","messageId":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","changedAt":"2026-11-27T10:00:00.000Z","atMs":1000}}}
;
const clear =
    \\{"_tag":"SetPin","conversationId":"11111111-1111-4111-8111-111111111111","personId":"person-1","messageId":null,"changedAt":"2026-11-27T10:01:00.000Z","atMs":2000}
;
const older =
    \\{"_tag":"SetPin","conversationId":"11111111-1111-4111-8111-111111111111","personId":"person-1","messageId":"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb","changedAt":"2026-11-27T10:00:00.000Z","atMs":500}
;
const later =
    \\{"_tag":"SetPin","conversationId":"22222222-2222-4222-8222-222222222222","personId":"person-1","messageId":"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb","changedAt":"2026-11-27T11:30:00.000Z","atMs":4500}
;
const future =
    \\{"_tag":"SetPin","conversationId":"22222222-2222-4222-8222-222222222222","personId":"person-1","messageId":"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb","changedAt":"2026-11-27T11:30:00.000Z","atMs":100000}
;
const another_person =
    \\{"_tag":"SetPin","conversationId":"22222222-2222-4222-8222-222222222222","personId":"person-2","messageId":null,"changedAt":"2026-11-27T11:30:00.000Z","atMs":4500}
;
const c1 = "11111111-1111-4111-8111-111111111111";
const c2 = "22222222-2222-4222-8222-222222222222";

pub fn sqliteConformance(allocator: std.mem.Allocator, io: std.Io, library_path: []const u8) !void {
    const Fixture = struct {
        fn now(_: ?*const anyopaque, _: std.Io) pin.ClockError!u64 {
            return 5_000;
        }
        fn event(_: ?*anyopaque, _: db.WriteObserver.Event, _: db.DatabaseError) void {}
        fn fault(_: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
            _ = try tx.execute("CREATE TRIGGER reject_fixture_receipt BEFORE INSERT ON shard_receipts " ++
                "WHEN NEW.command_id = 'rollback' BEGIN SELECT RAISE(ABORT, 'fixture'); END", &.{}, null);
        }
        fn legacyMarker(_: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
            _ = try tx.execute("CREATE TABLE pins_shard_backfill (id INTEGER PRIMARY KEY CHECK (id = 1), checked_at INTEGER NOT NULL)", &.{}, null);
            _ = try tx.execute("INSERT INTO pins_shard_backfill VALUES (1, 9000)", &.{}, null);
            _ = try tx.execute("DELETE FROM native_pins_backfill WHERE shard = ?1", &.{.{ .text = shard_id }}, null);
        }
    };
    var library = try sqlite.Library.open(library_path);
    defer library.close();
    var connection = try sqlite.Connection.open(&library, io, ":memory:", .{});
    defer connection.close() catch |err| std.log.err("Hosted pins fixture close failed: {s}", .{@errorName(err)});
    var writer: db.DurableWriter = .{ .client = connection.service(), .io = io, .allocator = allocator, .observer = .{ .context = null, .event = Fixture.event } };
    const shard: pin.PinsShard = .{ .id = shard_id, .person_id = "person-1", .writer = &writer, .digest = .standard, .clock = .{ .now_ms = Fixture.now } };
    try shard.initialize();
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    const before = try shard.snapshot(&arena, shard_id);
    try std.testing.expectEqual(@as(u64, 0), before.position.seq);
    try std.testing.expect(before.state == .null);
    try std.testing.expect(!(try shard.backfillChecked()));
    const first = (try shard.submitJson(&arena, source_first, .{})).response;
    try std.testing.expectEqual(@as(u64, 1), first.Accepted.position.seq);
    try std.testing.expectEqual(.Duplicate, std.meta.activeTag((try shard.submitJson(&arena, source_first, .{})).response));
    const doc = try protocol.Submit.decode(scratch, source_first, .{});
    defer doc.deinit();
    var request = doc.value;
    request.command.key[1] = "no-op";
    try std.testing.expectEqual(@as(u64, 2), (try shard.submit(&arena, request)).response.Accepted.position.seq);
    const older_json = try std.json.parseFromSliceLeaky(protocol.Json, scratch, older, .{});
    const clear_json = try std.json.parseFromSliceLeaky(protocol.Json, scratch, clear, .{});
    const later_json = try std.json.parseFromSliceLeaky(protocol.Json, scratch, later, .{});
    const other_json = try std.json.parseFromSliceLeaky(protocol.Json, scratch, another_person, .{});
    request.command.key[1] = "old";
    request.command.payload = older_json;
    try std.testing.expectEqualStrings("stale_pin", (try shard.submit(&arena, request)).response.Refused.reason);
    try std.testing.expectEqualStrings("stale_pin", (try shard.submit(&arena, request)).response.Refused.reason);
    request.command.payload = clear_json;
    try std.testing.expect((try shard.submit(&arena, request)).response.IdempotencyConflict.position == null);
    request.command.key[1] = "clear";
    try std.testing.expectEqual(@as(u64, 3), (try shard.submit(&arena, request)).response.Accepted.position.seq);
    request.command.payload = other_json;
    try std.testing.expectEqual(.wrong_person, (try shard.submit(&arena, request)).refused.reason);
    request.command.payload = try std.json.parseFromSliceLeaky(protocol.Json, scratch, future, .{});
    try std.testing.expectEqual(.future_clock, (try shard.submit(&arena, request)).refused.reason);
    request.command.key[0] = "person:person-1/";
    try std.testing.expectEqual(.wrong_origin, (try shard.submit(&arena, request)).refused.reason);
    request.command.key[0] = owner;
    request.command.stream = "person:person-2";
    try std.testing.expectEqual(.wrong_shard, (try shard.submit(&arena, request)).refused.reason);
    request.command.stream = shard_id;
    request.command.payload = later_json;
    request.command.key[1] = "rollback";
    try writer.write(.{ .context = null, .run = Fixture.fault });
    try std.testing.expectError(error.Constraint, shard.submit(&arena, request));
    try std.testing.expectEqual(@as(u64, 3), (try shard.head(&arena)).seq);
    const pulled = (try shard.pull(&arena, .{ .shard = shard_id, .epoch = 0, .after = 0, .limit = 2 })).Page;
    try std.testing.expectEqual(@as(u64, 2), pulled.through);
    try std.testing.expect(!pulled.done);
    try std.testing.expectEqual(@as(usize, 0), pulled.entries[1].events.len);
    var before_hibernation = try shard.state(allocator);
    defer before_hibernation.deinit();
    try std.testing.expect(before_hibernation.pins.findPin(c1).?.messageId == null);
    const old_hash = try before_hibernation.pins.canonicalHash(allocator, .standard);
    const reopened = shard;
    try reopened.initialize();
    var after_hibernation = try reopened.state(allocator);
    defer after_hibernation.deinit();
    try std.testing.expectEqual(old_hash, try after_hibernation.pins.canonicalHash(allocator, .standard));
    try std.testing.expectEqual(@as(u64, 3), (try reopened.compact(allocator)).seq);
    const compacted = try reopened.snapshot(&arena, shard_id);
    try std.testing.expectEqual(@as(u64, 3), compacted.position.seq);
    try std.testing.expect(compacted.state == .object);
    const resync = (try reopened.pull(&arena, .{ .shard = shard_id, .epoch = 0, .after = 2, .limit = 2 })).Resync;
    try std.testing.expectEqual(@as(u64, 3), resync.snapshotSeq);
    try std.testing.expectEqual(@as(u64, 1), (try reopened.advanceEpoch()).epoch);
    try std.testing.expectEqual(@as(u64, 1), (try reopened.submitJson(&arena, source_first, .{})).response.StaleEpoch.epoch);
    request = doc.value;
    request.epoch = 1;
    try std.testing.expectEqual(@as(u64, 0), (try reopened.submit(&arena, request)).response.Duplicate.position.epoch);

    const batch = try reopened.backfillBatch(allocator, &.{
        .{ .id = "bf-c2", .payload = later_json },
        .{ .id = "bf-c1-old", .payload = older_json },
        .{ .id = "bf-c2", .payload = later_json },
        .{ .id = "foreign", .payload = other_json },
    }, true);
    try std.testing.expectEqual(@as(usize, 2), batch.applied);
    try std.testing.expectEqual(@as(usize, 1), batch.kept);
    try std.testing.expectEqual(@as(usize, 3), batch.rejected.?.index);
    try std.testing.expectEqual(.wrong_person, batch.rejected.?.code);
    try std.testing.expect(!batch.checked);
    const settled = try reopened.backfillBatch(allocator, &.{.{ .id = "bf-c2", .payload = later_json }}, true);
    try std.testing.expectEqual(@as(usize, 1), settled.applied);
    try std.testing.expect(settled.checked);
    try std.testing.expectEqual(@as(u64, 4), (try reopened.head(&arena)).seq);
    var final = try reopened.state(allocator);
    defer final.deinit();
    try std.testing.expectEqualStrings("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", final.pins.findPin(c2).?.messageId.?);
    try std.testing.expect(final.pins.findPin(c1).?.messageId == null);
    try writer.write(.{ .context = null, .run = Fixture.legacyMarker });
    try std.testing.expect(!try reopened.backfillChecked());
    try reopened.initialize();
    try std.testing.expect(try reopened.backfillChecked());
    var wrong = reopened;
    wrong.person_id = "person-2";
    try std.testing.expectError(error.InvalidPayload, wrong.snapshot(&arena, shard_id));
    wrong.id = "person:person-2";
    try wrong.initialize();
    try std.testing.expect(!try wrong.backfillChecked());
    try std.testing.expectError(error.WrongShard, wrong.snapshot(&arena, shard_id));
}

test "v2 hosted request admission matches shard protocol scalar decoding and canonical hash" {
    const allocator = std.testing.allocator;
    const doc = try protocol.Submit.decode(allocator, source_first, .{});
    defer doc.deinit();
    try std.testing.expectEqualStrings("9e2128e6c0e614a9211795c4f788a0c849704a72dde6808ba8520a41e7f0090a", &(try doc.value.command.hash(allocator, .standard)));
    try std.testing.expectEqual(.person, try protocol.streamKind(doc.value.command.stream));
    try std.testing.expectError(error.InvalidPayload, protocol.streamKind("person:/\r"));
    const query = try protocol.Pull.fromQuery(&.{
        .{ .name = "v", .value = "0x2" },
        .{ .name = "shard", .value = "" },
        .{ .name = "epoch", .value = " \t" },
        .{ .name = "after", .value = " +1e1 " },
        .{ .name = "limit", .value = "3" },
        .{ .name = "limit", .value = "0b100" },
    });
    try std.testing.expectEqual(@as(u64, 0), query.epoch);
    try std.testing.expectEqual(@as(u64, 10), query.after);
    try std.testing.expectEqual(@as(u64, 4), query.limit);
    try std.testing.expectError(error.InvalidPayload, protocol.Submit.decode(allocator, "{\"version\":1,\"shard\":\"person:p\",\"epoch\":0,\"command\":{\"key\":[\"person:p\",\"k\"],\"stream\":\"person:p\",\"payload\":null}}", .{}));
    try std.testing.expect(pin.ownsOrigin("person-1", "person:person-1"));
    try std.testing.expect(pin.ownsOrigin("person-1", owner));
    try std.testing.expect(!pin.ownsOrigin("person-1", "person:person-1/"));
    try std.testing.expect(!pin.ownsOrigin("person-1", "person:person-10/device-a"));
    const failed: protocol.SubmitResult = .{ .IdempotencyConflict = .{ .key = .{ owner, "pin" }, .shard = shard_id, .position = null } };
    const wire = try std.json.Stringify.valueAlloc(allocator, failed, .{ .emit_null_optional_fields = false });
    defer allocator.free(wire);
    try std.testing.expect(std.mem.indexOf(u8, wire, "\"position\":null") != null);
}
