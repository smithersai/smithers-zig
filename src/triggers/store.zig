//! SQLite-backed trigger admission and read/write service.
const std = @import("std");
const common = @import("common.zig");
const claim = @import("claim.zig");
const policies = @import("schedule.zig");
const timezone = @import("timezone.zig");
const schema = @import("store_schema.zig");
const storage = @import("store_support.zig");
const row_reader = @import("store_row.zig");
const store_claim = @import("store_claim.zig");
const store_reads = @import("store_reads.zig");
const Allocator = std.mem.Allocator;
const Json = std.json.Value;

pub const Registration = struct {
    revision: u64,
    registered_at: i64,
    last_fired_at: ?i64,
};

pub fn SqlStore(comptime db: type, comptime crypto: type, comptime Trigger: type) type {
    return struct {
        writer: *db.DurableWriter,
        clock: common.Clock,
        zones: timezone.Resolver = .fixed_only,
        attempt_ids: AttemptIds = .secure,

        const Self = @This();
        const Rows = row_reader.Rows(db);
        const Claims = store_claim.Operations(db, crypto);
        const Reads = store_reads.Operations(db);

        pub const AttemptIds = Claims.AttemptIds;
        pub const ClaimReceipt = store_claim.ClaimReceipt;
        pub const ActiveRun = store_claim.ActiveRun;
        pub const Pending = store_claim.Pending;
        pub const Result = store_claim.Result;
        pub const Restore = store_claim.Restore;
        pub const HistoryQuery = store_reads.Query;
        pub const HistoryPage = store_reads.Page;
        pub const FireRecord = store_reads.Record;
        pub const Heartbeat = store_reads.Heartbeat;

        pub const Entry = struct {
            arena: ?*std.heap.ArenaAllocator,
            trigger: Trigger,
            revision: u64,
            registered_at: ?i64,
            last_fired_at: ?i64,
            pending_at: ?i64,
            active_run_id: ?[]const u8,
            active_claimed_at: ?i64,

            pub fn deinit(entry: *Entry) void {
                if (entry.arena) |arena| storage.freeArena(arena);
                entry.* = undefined;
            }

            pub fn schedule(entry: Entry) policies.Registered {
                return .{
                    .schedule = entry.trigger.schedule,
                    .registered_at = entry.registered_at,
                    .last_fired_at = entry.last_fired_at,
                };
            }
        };

        pub const Listed = struct { id: []const u8, entry: common.Error!Entry };
        pub const Listing = struct {
            arena: *std.heap.ArenaAllocator,
            items: []const Listed,

            pub fn deinit(listing: *Listing) void {
                storage.freeArena(listing.arena);
                listing.* = undefined;
            }
        };

        const entry_columns =
            \\SELECT trigger_id, flow_id, input_json, cron, timezone, overlap, catch_up, max_catch_up, enabled,
            \\       revision, registered_at_ms, last_fired_at_ms, pending_at_ms,
            \\       active_run_id, active_claimed_at_ms
            \\  FROM flows_triggers
        ;

        pub fn initialize(store: Self) common.Error!void {
            schema.migrate(db, store.writer) catch |err| return storage.mapError(err);
        }

        /// Registers a decoded declaration snapshot without discarding any active work.
        pub fn register(store: Self, allocator: Allocator, input: Json) common.Error!common.Admission(Registration) {
            try store.requireSqlite();
            const admission = try Trigger.make(allocator, store.services(), input);
            if (admission == .refused) return .{ .refused = admission.refused };
            const trigger = admission.admitted;
            const encoded = try std.json.Stringify.valueAlloc(allocator, trigger.input, .{});
            defer allocator.free(encoded);
            const registered = store.clock.now(store.clock.context, store.writer.io);
            if (!common.validDate(registered)) return error.InvalidOptions;
            var insertion: Insert = .{ .trigger = trigger, .json = encoded, .registered_at = registered };
            const transaction: db.Body = .{ .context = &insertion, .run = Insert.write };
            store.writer.write(transaction) catch |err| return storage.mapError(err);
            return .{ .admitted = insertion.registration orelse return error.Store };
        }

        /// An entry pins its arena until deinit. The time zone resolver retains zone-data ownership.
        pub fn get(store: Self, allocator: Allocator, id: []const u8) common.Error!?Entry {
            try store.requireSqlite();
            if (!storage.validId(id)) return error.InvalidOptions;
            const arena = try storage.makeArena(allocator);
            errdefer storage.freeArena(arena);
            const values = Rows.query(15, store.writer, arena.allocator(), entry_columns ++ " WHERE trigger_id = ?1", &.{.{ .text = id }}) catch |err| return storage.mapError(err);
            const row = values orelse {
                storage.freeArena(arena);
                return null;
            };
            var entry = try store.decodeEntry(arena.allocator(), row);
            entry.arena = arena;
            return entry;
        }

        /// Decoded entries borrow from the listing. Malformed declarations carry a per-row error.
        pub fn list(store: Self, allocator: Allocator) common.Error!Listing {
            try store.requireSqlite();
            const arena = try storage.makeArena(allocator);
            errdefer storage.freeArena(arena);
            var state: List = .{ .allocator = allocator, .arena = arena.allocator() };
            defer state.rows.deinit(allocator);
            store.writer.query(entry_columns ++ " ORDER BY trigger_id", &.{}, .{ .context = &state, .row = List.read }) catch |err| return storage.mapError(err);
            const items = try state.arena.alloc(Listed, state.rows.items.len);
            for (items, state.rows.items) |*item, row| {
                const id = Rows.string(row[0]) catch |err| {
                    item.* = .{ .id = "<invalid trigger id>", .entry = storage.mapError(err) };
                    continue;
                };
                const entry = store.decodeEntry(state.arena, row);
                if (entry) |_| {} else |err| switch (err) {
                    error.OutOfMemory, error.Canceled => return err,
                    else => {},
                }
                item.* = .{ .id = id, .entry = entry };
            }
            return .{ .arena = arena, .items = items };
        }

        pub fn claimFire(store: Self, allocator: Allocator, fire: claim.ClaimFire) common.Error!ClaimReceipt {
            try store.requireSqlite();
            return store.operations().claimFire(allocator, fire);
        }

        pub fn claimPending(store: Self, allocator: Allocator, pending: Pending) common.Error!?ClaimReceipt {
            try store.requireSqlite();
            return store.operations().claimPending(allocator, pending);
        }

        pub fn recordResult(store: Self, result: Result) common.Error!void {
            try store.requireSqlite();
            return store.operations().recordResult(result);
        }

        pub fn restorePending(store: Self, restore: Restore) common.Error!void {
            try store.requireSqlite();
            return store.operations().restorePending(restore);
        }

        pub fn activeRun(store: Self, allocator: Allocator, id: []const u8) common.Error!?ActiveRun {
            try store.requireSqlite();
            return store.operations().activeRun(allocator, id);
        }

        pub fn inspectActive(store: Self, allocator: Allocator, id: []const u8) common.Error!?[]u8 {
            try store.requireSqlite();
            return store.reads().inspectActive(allocator, id);
        }

        pub fn activeOccurrence(store: Self, allocator: Allocator, id: []const u8, run: []const u8) common.Error!?i64 {
            try store.requireSqlite();
            return store.reads().activeOccurrence(allocator, id, run);
        }

        pub fn clearActive(store: Self, id: []const u8, run: []const u8) common.Error!void {
            try store.requireSqlite();
            return store.reads().clearActive(id, run);
        }

        pub fn history(store: Self, allocator: Allocator, query: HistoryQuery) common.Error!HistoryPage {
            try store.requireSqlite();
            return store.reads().history(allocator, query);
        }

        pub fn pruneFires(store: Self, cutoff: i64) common.Error!u64 {
            try store.requireSqlite();
            return store.reads().prune(cutoff);
        }

        pub fn heartbeat(store: Self, host: []const u8, ticked_at: i64) common.Error!void {
            try store.requireSqlite();
            return store.reads().heartbeat(host, ticked_at);
        }

        pub fn lastHeartbeat(store: Self, allocator: Allocator) common.Error!?Heartbeat {
            try store.requireSqlite();
            return store.reads().lastHeartbeat(allocator);
        }

        fn services(store: Self) policies.Services {
            return .{ .clock = store.clock, .io = store.writer.io, .zones = store.zones };
        }

        fn operations(store: Self) Claims {
            return .{ .writer = store.writer, .clock = store.clock, .attempt_ids = store.attempt_ids };
        }

        fn reads(store: Self) Reads {
            return .{ .writer = store.writer };
        }

        fn requireSqlite(store: Self) common.Error!void {
            if (store.writer.client.dialect != .sqlite) return error.Store;
        }

        fn decodeEntry(store: Self, allocator: Allocator, row: [15]db.Value) common.Error!Entry {
            const declaration = decodeJson(allocator, row) catch |err| return storage.mapError(err);
            const decoded = try Trigger.make(allocator, store.services(), declaration);
            const trigger = if (decoded == .admitted) decoded.admitted else return error.Store;
            return .{
                .arena = null,
                .trigger = trigger,
                .revision = Rows.revision(row[9]) catch |err| return storage.mapError(err),
                .registered_at = Rows.time(row[10]) catch |err| return storage.mapError(err),
                .last_fired_at = Rows.time(row[11]) catch |err| return storage.mapError(err),
                .pending_at = Rows.time(row[12]) catch |err| return storage.mapError(err),
                .active_run_id = Rows.optionalText(row[13]) catch |err| return storage.mapError(err),
                .active_claimed_at = Rows.time(row[14]) catch |err| return storage.mapError(err),
            };
        }

        fn decodeJson(arena: Allocator, row: [15]db.Value) db.DatabaseError!Json {
            var declaration: std.json.ObjectMap = .empty;
            try declaration.ensureTotalCapacity(arena, 9);
            try putText(&declaration, "id", row[0]);
            try putText(&declaration, "flowId", row[1]);
            const bytes = try Rows.string(row[2]);
            const payload = std.json.parseFromSliceLeaky(Json, arena, bytes, .{}) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.Schema,
            };
            declaration.putAssumeCapacity("input", payload);
            try putText(&declaration, "cron", row[3]);
            if (row[4] != .null) try putText(&declaration, "timezone", row[4]);
            try putText(&declaration, "overlap", row[5]);
            try putText(&declaration, "catchUp", row[6]);
            declaration.putAssumeCapacity("maxCatchUp", .{ .integer = try Rows.int(row[7]) });
            declaration.putAssumeCapacity("enabled", .{ .bool = try Rows.boolean(row[8]) });
            return .{ .object = declaration };
        }

        fn putText(object: *std.json.ObjectMap, name: []const u8, value: db.Value) db.DatabaseError!void {
            object.putAssumeCapacity(name, .{ .string = try Rows.string(value) });
        }

        const List = struct {
            allocator: Allocator,
            arena: Allocator,
            rows: std.ArrayList([15]db.Value) = .empty,

            fn read(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
                const list_: *List = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
                const row = try Rows.detach(15, list_.arena, fields);
                try list_.rows.append(list_.allocator, row);
            }
        };

        const Insert = struct {
            trigger: Trigger,
            json: []const u8,
            registered_at: i64,
            registration: ?Registration = null,

            fn write(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
                const insert: *Insert = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
                const trigger = insert.trigger;
                insert.registration = null;
                const changed = try tx.execute(
                    \\INSERT INTO flows_triggers
                    \\  (trigger_id, flow_id, input_json, cron, timezone, overlap, catch_up, max_catch_up,
                    \\   enabled, revision, registered_at_ms)
                    \\  VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 1, ?10)
                    \\  ON CONFLICT (trigger_id) DO UPDATE SET
                    \\    flow_id = excluded.flow_id, input_json = excluded.input_json, cron = excluded.cron,
                    \\    timezone = excluded.timezone, overlap = excluded.overlap, catch_up = excluded.catch_up,
                    \\    max_catch_up = excluded.max_catch_up, enabled = excluded.enabled,
                    \\    revision = flows_triggers.revision + 1,
                    \\    registered_at_ms = COALESCE(flows_triggers.registered_at_ms, excluded.registered_at_ms)
                , &.{
                    .{ .text = trigger.id },
                    .{ .text = trigger.flow_id },
                    .{ .text = insert.json },
                    .{ .text = trigger.schedule.cron.expression },
                    Rows.text(trigger.schedule.cron.timezone_name),
                    .{ .text = @tagName(trigger.schedule.overlap) },
                    .{ .text = @tagName(trigger.schedule.catch_up) },
                    .{ .integer = @intCast(trigger.schedule.max_catch_up) },
                    .{ .integer = @intFromBool(trigger.enabled) },
                    .{ .integer = insert.registered_at },
                }, null);
                if (changed != 1) return error.Schema;
                var scratch = std.heap.ArenaAllocator.init(tx.writer.allocator);
                defer scratch.deinit();
                const row = (try Rows.read(
                    3,
                    tx,
                    scratch.allocator(),
                    "SELECT revision, registered_at_ms, last_fired_at_ms FROM flows_triggers WHERE trigger_id = ?1",
                    &.{.{ .text = trigger.id }},
                )) orelse return error.Schema;
                insert.registration = .{
                    .revision = try Rows.revision(row[0]),
                    .registered_at = (try Rows.time(row[1])) orelse return error.Schema,
                    .last_fired_at = try Rows.time(row[2]),
                };
            }
        };
    };
}
