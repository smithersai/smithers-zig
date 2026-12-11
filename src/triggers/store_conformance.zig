//! Real SQLite conformance across independent host connections.
const std = @import("std");
const common = @import("common.zig");
const planner = @import("claim.zig");

pub fn sqliteConformance(
    comptime Store: type,
    comptime db: type,
    comptime sqlite: type,
    allocator: std.mem.Allocator,
    io: std.Io,
    library_path: []const u8,
) !void {
    const Fixture = struct {
        at: i64 = 1000,
        serial: usize = 0,

        fn now(context: ?*anyopaque, _: std.Io) i64 {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            return self.at;
        }

        fn mint(context: ?*anyopaque, arena: std.mem.Allocator, _: std.Io) common.Error![]const u8 {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            self.serial += 1;
            return std.fmt.allocPrint(arena, "attempt-{d}", .{self.serial});
        }

        fn observe(_: ?*anyopaque, _: db.WriteObserver.Event, _: db.DatabaseError) void {}

        const Count = struct {
            result: ?i64 = null,

            fn row(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
                const self: *Count = @ptrCast(@alignCast(context.?));
                if (self.result != null or fields.len != 1 or fields[0].value != .integer) return error.Schema;
                self.result = fields[0].value.integer;
            }
        };
    };
    var dir = std.testing.tmpDir(.{});
    defer dir.cleanup();
    var absolute: [std.fs.max_path_bytes]u8 = undefined;
    const len = try dir.dir.realPath(io, &absolute);
    const path = try std.fmt.allocPrintSentinel(allocator, "{s}/triggers.sqlite", .{absolute[0..len]}, 0);
    defer allocator.free(path);
    var library = try sqlite.Library.open(library_path);
    defer library.close();
    var first = try sqlite.Connection.open(&library, io, path, .{});
    defer first.close() catch @panic("could not close trigger-store writer A");
    var second = try sqlite.Connection.open(&library, io, path, .{});
    defer second.close() catch @panic("could not close trigger-store writer B");
    const observe: db.WriteObserver = .{ .context = null, .event = Fixture.observe };
    var writer_a: db.DurableWriter = .{
        .client = first.service(),
        .io = io,
        .allocator = allocator,
        .observer = observe,
    };
    var writer_b = writer_a;
    writer_b.client = second.service();
    var fixture: Fixture = .{};
    const clock: common.Clock = .{ .context = &fixture, .now = Fixture.now };
    const attempts: Store.AttemptIds = .{ .context = &fixture, .mint = Fixture.mint };
    const a: Store = .{ .writer = &writer_a, .clock = clock, .attempt_ids = attempts };
    const b: Store = .{ .writer = &writer_b, .clock = clock, .attempt_ids = attempts };
    try a.initialize();
    try b.initialize();
    var count: Fixture.Count = .{};
    try writer_b.query("SELECT COUNT(*) FROM flows_trigger_migrations", &.{}, .{
        .context = &count,
        .row = Fixture.Count.row,
    });
    try std.testing.expectEqual(@as(?i64, 6), count.result);
    const raw =
        \\{"id":"task:nightly","flowId":"flow","input":{"revision":1},"cron":"* * * * *",
        \\ "overlap":"buffer-one","catchUp":"one","maxCatchUp":1,"enabled":true}
    ;
    var registration = try std.json.parseFromSlice(std.json.Value, allocator, raw, .{});
    defer registration.deinit();
    const admitted = (try a.register(allocator, registration.value)).admitted;
    try std.testing.expectEqual(@as(u64, 1), admitted.revision);
    fixture.at = 2_000;
    registration.value.object.getPtr("input").?.object.getPtr("revision").?.* = .{ .integer = 2 };
    const edited = (try b.register(allocator, registration.value)).admitted;
    try std.testing.expectEqual(@as(i64, 1000), edited.registered_at);
    try std.testing.expectEqual(@as(u64, 2), edited.revision);
    var entry = (try a.get(allocator, "task:nightly")).?;
    defer entry.deinit();
    try std.testing.expectEqual(@as(i64, 2), entry.trigger.input.object.get("revision").?.integer);
    try std.testing.expectEqualStrings("flow", entry.trigger.flow_id);
    try std.testing.expectEqual(@as(?i64, null), entry.active_claimed_at);

    const first_fire: planner.ClaimFire = .{
        .trigger_id = "task:nightly",
        .occurrence = 60_000,
        .expected_revision = 2,
    };
    var stale = first_fire;
    stale.expected_revision = 1;
    try std.testing.expectError(error.RevisionMismatch, b.claimFire(allocator, stale));
    count.result = null;
    try writer_a.query("SELECT COUNT(*) FROM flows_trigger_fires", &.{}, .{
        .context = &count,
        .row = Fixture.Count.row,
    });
    try std.testing.expectEqual(@as(?i64, 0), count.result);
    fixture.at = 60_001;
    var starting = try a.claimFire(allocator, first_fire);
    defer starting.deinit();
    const original = starting.claim.fire.reservation_id;
    try std.testing.expectEqualStrings("trigger-reservation:task:nightly:attempt-1:60000", original);
    var duplicate = try b.claimFire(allocator, first_fire);
    defer duplicate.deinit();
    try std.testing.expect(duplicate.claim == .unclaimed);
    var later = first_fire;
    later.occurrence = 120_000;
    var buffer_a = try b.claimFire(allocator, later);
    defer buffer_a.deinit();
    later.occurrence = 180_000;
    var buffer_b = try a.claimFire(allocator, later);
    defer buffer_b.deinit();
    try std.testing.expect(buffer_a.claim == .buffer and buffer_b.claim == .buffer);
    count.result = null;
    try writer_b.query("SELECT COUNT(*) FROM flows_trigger_fires WHERE outcome = 'skipped'", &.{}, .{
        .context = &count,
        .row = Fixture.Count.row,
    });
    try std.testing.expectEqual(@as(?i64, 1), count.result);

    try std.testing.expectError(error.StaleOwner, b.recordResult(.{
        .trigger_id = first_fire.trigger_id,
        .result = .{
            .occurrence = first_fire.occurrence,
            .outcome = .launched,
            .reservation_id = "stale",
            .run_id = "one",
        },
    }));
    try a.recordResult(.{
        .trigger_id = first_fire.trigger_id,
        .result = .{
            .occurrence = first_fire.occurrence,
            .outcome = .launched,
            .reservation_id = original,
            .run_id = "one",
        },
    });
    var launched = (try b.get(allocator, first_fire.trigger_id)).?;
    defer launched.deinit();
    try std.testing.expectEqual(@as(?i64, 180_000), launched.last_fired_at);
    try std.testing.expectEqualStrings("one", launched.active_run_id.?);
    const settled: Store.Result = .{
        .trigger_id = first_fire.trigger_id,
        .result = .{ .occurrence = first_fire.occurrence, .outcome = .completed, .run_id = "one" },
    };
    try b.recordResult(settled);
    try a.recordResult(settled);

    fixture.at = 180_001;
    var pending = (try b.claimPending(allocator, .{ .trigger_id = first_fire.trigger_id, .expected_revision = 2 })).?;
    defer pending.deinit();
    try std.testing.expectEqual(@as(i64, 180_000), pending.occurrence);
    try std.testing.expect(pending.claim == .fire);
    const no_pending = try a.claimPending(allocator, .{ .trigger_id = first_fire.trigger_id, .expected_revision = 2 });
    try std.testing.expect(no_pending == null);
    fixture.at += planner.reservation_lease_ms;
    try std.testing.expect(try a.activeRun(allocator, first_fire.trigger_id) == null);
    var reclaimed = (try a.claimPending(allocator, .{ .trigger_id = first_fire.trigger_id, .expected_revision = 2 })).?;
    defer reclaimed.deinit();
    const replacement = reclaimed.claim.fire.reservation_id;
    try std.testing.expect(!std.mem.eql(u8, replacement, pending.claim.fire.reservation_id));
    try std.testing.expectError(error.StaleOwner, b.recordResult(.{
        .trigger_id = first_fire.trigger_id,
        .result = .{
            .occurrence = later.occurrence,
            .outcome = .failed,
            .reservation_id = pending.claim.fire.reservation_id,
        },
    }));
    try b.recordResult(.{
        .trigger_id = first_fire.trigger_id,
        .result = .{
            .occurrence = later.occurrence,
            .outcome = .launched,
            .reservation_id = replacement,
            .run_id = "two",
        },
    });
    var result = (try a.get(allocator, first_fire.trigger_id)).?;
    defer result.deinit();
    try std.testing.expectEqual(@as(?i64, 180_000), result.last_fired_at);
    try std.testing.expectEqual(@as(?i64, null), result.pending_at);
    try std.testing.expectEqualStrings("two", result.active_run_id.?);
}
