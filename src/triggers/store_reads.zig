//! SQLite trigger history, explicit owner reads and scheduler housekeeping.
const std = @import("std");
const common = @import("common.zig");
const claim = @import("claim.zig");
const support = @import("store_support.zig");
const row_reader = @import("store_row.zig");
const Allocator = std.mem.Allocator;

pub const Fire = struct { trigger_id: []const u8, occurrence: i64 };
pub const Record = struct {
    fire: Fire,
    outcome: ?claim.Outcome,
    run_id: ?[]const u8,
    detail: ?[]const u8,
};
pub const Query = struct {
    trigger_id: ?[]const u8 = null,
    run_id: ?[]const u8 = null,
    outcome: ?claim.Outcome = null,
    cursor: ?Fire = null,
    limit: ?u64 = null,
};
pub const Page = struct {
    arena: *std.heap.ArenaAllocator,
    items: []const Record,
    next_cursor: ?Fire,

    pub fn deinit(page: *Page) void {
        support.freeArena(page.arena);
        page.* = undefined;
    }
};
pub const Heartbeat = struct {
    allocator: Allocator,
    host: []const u8,
    ticked_at: i64,

    pub fn deinit(heartbeat: *Heartbeat) void {
        heartbeat.allocator.free(heartbeat.host);
        heartbeat.* = undefined;
    }
};

pub fn Operations(comptime db: type) type {
    return struct {
        writer: *db.DurableWriter,
        const Self = @This();
        const Rows = row_reader.Rows(db);

        pub fn history(operations: Self, allocator: Allocator, query: Query) common.Error!Page {
            if (query.limit) |limit| {
                if (limit == 0 or limit > common.max_safe_integer) return error.InvalidOptions;
            }
            const arena = try support.makeArena(allocator);
            errdefer support.freeArena(arena);
            var records: ReadHistory = .{ .arena = arena.allocator() };
            operations.writer.query(
                \\SELECT trigger_id, occurrence_at_ms, outcome, run_id, error
                \\  FROM flows_trigger_fires
                \\ WHERE (?1 IS NULL OR trigger_id = ?1) AND (?2 IS NULL OR run_id = ?2)
                \\   AND (?3 IS NULL OR outcome = ?3)
                \\   AND (?4 IS NULL OR occurrence_at_ms < ?4 OR (occurrence_at_ms = ?4 AND trigger_id < ?5))
                \\ ORDER BY occurrence_at_ms DESC, trigger_id DESC LIMIT ?6
            , &.{
                Rows.text(query.trigger_id),
                Rows.text(query.run_id),
                Rows.text(if (query.outcome) |outcome| @tagName(outcome) else null),
                Rows.instant(if (query.cursor) |cursor| cursor.occurrence else null),
                Rows.text(if (query.cursor) |cursor| cursor.trigger_id else null),
                .{ .integer = if (query.limit) |limit| @as(i64, @intCast(limit)) + 1 else -1 },
            }, .{ .context = &records, .row = ReadHistory.visit }) catch |err| return support.mapError(err);
            const all = records.items.items;
            const count: u64 = @intCast(all.len);
            const len: usize = @intCast(@min(count, query.limit orelse count));
            return .{
                .arena = arena,
                .items = all[0..len],
                .next_cursor = if (len < all.len) all[len - 1].fire else null,
            };
        }

        pub fn prune(operations: Self, cutoff: i64) common.Error!u64 {
            if (@abs(cutoff) > common.max_safe_integer) return error.InvalidOptions;
            return operations.write(
                \\DELETE FROM flows_trigger_fires
                \\ WHERE occurrence_at_ms < ?1 AND (outcome IS NULL OR outcome <> 'launched')
                \\   AND NOT EXISTS (
                \\     SELECT 1 FROM flows_triggers t WHERE t.trigger_id = flows_trigger_fires.trigger_id
                \\       AND (t.pending_at_ms = occurrence_at_ms OR t.active_run_id = run_id
                \\         OR (substr(t.active_run_id, 1, length(?2)) = ?2
                \\           AND t.active_run_id LIKE '%:' || CAST(occurrence_at_ms AS TEXT)))
                \\   )
            , &.{ .{ .integer = cutoff }, .{ .text = claim.reservation_prefix } });
        }

        pub fn heartbeat(operations: Self, host: []const u8, ticked_at: i64) common.Error!void {
            if (!support.validId(host) or !common.validDate(ticked_at)) return error.InvalidOptions;
            const changed = try operations.write(
                \\INSERT INTO flows_scheduler_heartbeat (host, ticked_at_ms) VALUES (?1, ?2)
                \\ ON CONFLICT (host) DO UPDATE SET ticked_at_ms = excluded.ticked_at_ms
            , &.{ .{ .text = host }, .{ .integer = ticked_at } });
            if (changed != 1) return error.Store;
        }

        pub fn lastHeartbeat(operations: Self, allocator: Allocator) common.Error!?Heartbeat {
            var scratch: std.heap.ArenaAllocator = .init(allocator);
            defer scratch.deinit();
            const row = (Rows.query(2, operations.writer, scratch.allocator(),
                \\SELECT host, ticked_at_ms FROM flows_scheduler_heartbeat
                \\ ORDER BY ticked_at_ms DESC, host ASC LIMIT 1
            , &.{}) catch |err| return support.mapError(err)) orelse return null;
            const host = Rows.string(row[0]) catch |err| return support.mapError(err);
            const at = (Rows.time(row[1]) catch |err| return support.mapError(err)) orelse return error.Store;
            return .{ .allocator = allocator, .host = try allocator.dupe(u8, host), .ticked_at = at };
        }

        /// Reads the hold without mutating the lease, for losing-start reconciliation.
        pub fn inspectActive(operations: Self, allocator: Allocator, id: []const u8) common.Error!?[]u8 {
            if (!support.validId(id)) return error.InvalidOptions;
            var scratch: std.heap.ArenaAllocator = .init(allocator);
            defer scratch.deinit();
            const row = (Rows.query(1, operations.writer, scratch.allocator(), "SELECT active_run_id FROM flows_triggers WHERE trigger_id = ?1", &.{.{ .text = id }}) catch |err| return support.mapError(err)) orelse return error.UnknownTrigger;
            const run = (Rows.optionalText(row[0]) catch |err| return support.mapError(err)) orelse return null;
            return try allocator.dupe(u8, run);
        }

        pub fn activeOccurrence(operations: Self, allocator: Allocator, id: []const u8, run: []const u8) common.Error!?i64 {
            if (!support.validId(id) or !support.validId(run)) return error.InvalidOptions;
            var scratch: std.heap.ArenaAllocator = .init(allocator);
            defer scratch.deinit();
            const row = (Rows.query(2, operations.writer, scratch.allocator(),
                \\SELECT t.trigger_id, (
                \\    SELECT f.occurrence_at_ms FROM flows_trigger_fires f
                \\     WHERE f.trigger_id = t.trigger_id AND f.run_id = ?2 AND f.outcome = 'launched'
                \\     ORDER BY f.occurrence_at_ms DESC LIMIT 1
                \\  ) FROM flows_triggers t WHERE t.trigger_id = ?1
            , &.{ .{ .text = id }, .{ .text = run } }) catch |err| return support.mapError(err)) orelse
                return error.UnknownTrigger;
            if (claim.isReservation(run)) return claim.reservationOccurrence(run);
            return Rows.time(row[1]) catch |err| return support.mapError(err);
        }

        pub fn clearActive(operations: Self, id: []const u8, run: []const u8) common.Error!void {
            if (!support.validId(id) or !support.validId(run)) return error.InvalidOptions;
            const changed = try operations.write(
                \\UPDATE flows_triggers SET active_run_id = NULL, active_claimed_at_ms = NULL
                \\ WHERE trigger_id = ?1 AND active_run_id = ?2
            , &.{ .{ .text = id }, .{ .text = run } });
            if (changed > 1) return error.Store;
        }

        fn write(operations: Self, sql: []const u8, args: []const db.Value) common.Error!u64 {
            var update: Change = .{ .sql = sql, .args = args };
            operations.writer.write(.{ .context = &update, .run = Change.run }) catch |err| return support.mapError(err);
            return update.changed;
        }

        const Change = struct {
            sql: []const u8,
            args: []const db.Value,
            changed: u64 = 0,

            fn run(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
                const change: *Change = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
                change.changed = try tx.execute(change.sql, change.args, null);
            }
        };

        const ReadHistory = struct {
            arena: Allocator,
            items: std.ArrayList(Record) = .empty,

            fn visit(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
                const result: *ReadHistory = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
                const row = try Rows.detach(5, result.arena, fields);
                const outcome = if (try Rows.optionalText(row[2])) |tag|
                    std.meta.stringToEnum(claim.Outcome, tag) orelse return error.Schema
                else
                    null;
                try result.items.append(result.arena, .{
                    .fire = .{
                        .trigger_id = try Rows.string(row[0]),
                        .occurrence = (try Rows.time(row[1])) orelse return error.Schema,
                    },
                    .outcome = outcome,
                    .run_id = try Rows.optionalText(row[3]),
                    .detail = try Rows.optionalText(row[4]),
                });
            }
        };
    };
}
