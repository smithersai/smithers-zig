//! Durable claim and settlement execution over the pure claim planner.
const std = @import("std");
const common = @import("common.zig");
const schedule = @import("schedule.zig");
const planner = @import("claim.zig");
const support = @import("store_support.zig");
const row_reader = @import("store_row.zig");
const Allocator = std.mem.Allocator;

pub const Pending = struct { trigger_id: []const u8, expected_revision: u64 };
pub const Result = struct { trigger_id: []const u8, result: planner.Result, detail: ?[]const u8 = null };
pub const Restore = struct { trigger_id: []const u8, occurrence: i64, reservation_id: []const u8 };

pub const ClaimReceipt = struct {
    arena: *std.heap.ArenaAllocator,
    occurrence: i64,
    claim: planner.Claim,

    pub fn deinit(receipt: *ClaimReceipt) void {
        support.freeArena(receipt.arena);
        receipt.* = undefined;
    }
};

pub const ActiveRun = struct {
    arena: *std.heap.ArenaAllocator,
    run_id: []const u8,

    pub fn deinit(active: *ActiveRun) void {
        support.freeArena(active.arena);
        active.* = undefined;
    }
};

pub fn Operations(comptime db: type, comptime crypto: type) type {
    return struct {
        writer: *db.DurableWriter,
        clock: common.Clock,
        attempt_ids: AttemptIds,
        const Self = @This();
        const Rows = row_reader.Rows(db);
        const State = support.State(db);

        pub const AttemptIds = struct {
            context: ?*anyopaque = null,
            mint: *const fn (?*anyopaque, Allocator, std.Io) common.Error![]const u8,

            pub const secure: AttemptIds = .{ .mint = uuid };

            fn uuid(_: ?*anyopaque, arena: Allocator, io: std.Io) common.Error![]const u8 {
                var value: crypto.Uuid = undefined;
                io.randomSecure(&value.bytes) catch |err| return support.mapError(err);
                value.bytes[6] = (value.bytes[6] & 0x0f) | 0x40;
                value.bytes[8] = (value.bytes[8] & 0x3f) | 0x80;
                return arena.dupe(u8, &value.text());
            }
        };

        pub fn claimFire(operations: Self, allocator: Allocator, fire: planner.ClaimFire) common.Error!ClaimReceipt {
            if (!common.validDate(fire.occurrence)) return error.InvalidOptions;
            return (try operations.claim(allocator, .{ .fire = fire })) orelse error.Store;
        }

        pub fn claimPending(operations: Self, allocator: Allocator, pending: Pending) common.Error!?ClaimReceipt {
            return operations.claim(allocator, .{ .pending = pending });
        }

        pub fn recordResult(operations: Self, result: Result) common.Error!void {
            if (!support.validId(result.trigger_id) or !common.validDate(result.result.occurrence)) {
                return error.InvalidOptions;
            }
            var op: Settlement = .{ .input = result };
            try op.state.write(operations.writer, .{ .context = &op, .run = Settlement.write });
        }

        /// Disarms this attempt and retains the newest pending occurrence under the same owner fence.
        pub fn restorePending(operations: Self, restore: Restore) common.Error!void {
            if (!support.validId(restore.trigger_id) or !common.validDate(restore.occurrence)) return error.InvalidOptions;
            var op: Compensation = .{ .input = restore };
            try op.state.write(operations.writer, .{ .context = &op, .run = Compensation.write });
        }

        /// Reads the active hold or transactionally rearms one abandoned by an expired reservation.
        pub fn activeRun(operations: Self, allocator: Allocator, id: []const u8) common.Error!?ActiveRun {
            if (!support.validId(id)) return error.InvalidOptions;
            const now = operations.clock.now(operations.clock.context, operations.writer.io);
            if (!common.validDate(now)) return error.InvalidOptions;
            const arena = try support.makeArena(allocator);
            errdefer support.freeArena(arena);
            var op: Recover = .{ .arena = arena, .id = id, .now = now };
            try op.state.write(operations.writer, .{ .context = &op, .run = Recover.write });
            if (op.run_id) |run| return .{ .arena = arena, .run_id = run };
            support.freeArena(arena);
            return null;
        }

        const Request = union(enum) {
            fire: planner.ClaimFire,
            pending: Pending,

            fn id(request: Request) []const u8 {
                return switch (request) {
                    .fire => |fire| fire.trigger_id,
                    .pending => |pending| pending.trigger_id,
                };
            }

            fn fireAt(request: Request, snapshot: planner.Snapshot) ?planner.ClaimFire {
                return switch (request) {
                    .fire => |fire| fire,
                    .pending => |pending| .{
                        .trigger_id = pending.trigger_id,
                        .occurrence = snapshot.pending orelse return null,
                        .expected_revision = pending.expected_revision,
                        .resume_buffered = true,
                    },
                };
            }
        };

        fn claim(operations: Self, allocator: Allocator, request: Request) common.Error!?ClaimReceipt {
            if (!support.validId(request.id())) return error.InvalidOptions;
            const now = operations.clock.now(operations.clock.context, operations.writer.io);
            if (!common.validDate(now)) return error.InvalidOptions;
            const arena = try support.makeArena(allocator);
            errdefer support.freeArena(arena);
            var op: Claim = .{ .arena = arena, .request = request, .attempt_ids = operations.attempt_ids, .now = now };
            try op.state.write(operations.writer, .{ .context = &op, .run = Claim.write });
            if (op.receipt) |receipt| return receipt;
            support.freeArena(arena);
            return null;
        }

        const Claim = struct {
            arena: *std.heap.ArenaAllocator,
            request: Request,
            attempt_ids: AttemptIds,
            now: i64,
            receipt: ?ClaimReceipt = null,
            state: State = .{},

            fn write(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
                const op: *Claim = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
                _ = op.arena.reset(.free_all);
                op.receipt = null;
                op.state.refusal = null;
                const arena = op.arena.allocator();
                var snapshot = (try readSnapshot(tx, arena, op.request.id())) orelse {
                    return op.state.reject(error.UnknownTrigger);
                };
                const fire = op.request.fireAt(snapshot) orelse return;
                planner.fence(snapshot, fire) catch |err| return op.state.reject(err);
                const target = [_]db.Value{ .{ .text = fire.trigger_id }, .{ .integer = fire.occurrence } };
                const inserted = try tx.execute(
                    "INSERT INTO flows_trigger_fires (trigger_id, occurrence_at_ms) VALUES (?1, ?2) " ++
                        "ON CONFLICT (trigger_id, occurrence_at_ms) DO NOTHING",
                    &target,
                    null,
                );
                if (inserted > 1) return error.Schema;
                if (inserted == 0) {
                    snapshot.existing_fire = (try readFire(tx, arena, fire.trigger_id, fire.occurrence)) orelse
                        return error.Schema;
                }
                if (snapshot.active_run_id) |held| {
                    if (planner.reservationOccurrence(held)) |instant| {
                        snapshot.active_fire = try readFire(tx, arena, fire.trigger_id, instant);
                    }
                }
                const token = op.attempt_ids.mint(op.attempt_ids.context, arena, tx.writer.io) catch |err| {
                    return op.state.reject(err);
                };
                if (!support.validId(token)) return op.state.reject(error.InvalidOptions);
                const id = try planner.reservationId(arena, fire.trigger_id, fire.occurrence, token);
                const decision = planner.decide(.{
                    .fire = fire,
                    .snapshot = snapshot,
                    .reservation_id = id,
                    .claimed_at = op.now,
                }) catch |err| return op.state.reject(err);
                for (decision.writes()) |write_| try apply(tx, fire.trigger_id, write_);
                if (op.request == .pending and decision.claim != .unclaimed and decision.claim != .buffer) {
                    const count = try tx.execute(
                        "UPDATE flows_triggers SET pending_at_ms = NULL WHERE trigger_id = ?1",
                        &.{.{ .text = fire.trigger_id }},
                        null,
                    );
                    if (count != 1) return error.Schema;
                }
                op.receipt = .{ .arena = op.arena, .occurrence = fire.occurrence, .claim = decision.claim };
            }
        };

        fn readSnapshot(tx: *db.Transaction, arena: Allocator, id: []const u8) db.DatabaseError!?planner.Snapshot {
            const row = (try Rows.read(6, tx, arena,
                \\SELECT enabled, revision, overlap, active_run_id, active_claimed_at_ms, pending_at_ms
                \\  FROM flows_triggers WHERE trigger_id = ?1
            , &.{.{ .text = id }})) orelse return null;
            return .{
                .enabled = try Rows.boolean(row[0]),
                .revision = try Rows.revision(row[1]),
                .overlap = std.meta.stringToEnum(schedule.Overlap, try Rows.string(row[2])) orelse return error.Schema,
                .active_run_id = try Rows.optionalText(row[3]),
                .active_claimed_at = try Rows.time(row[4]),
                .pending = try Rows.time(row[5]),
            };
        }

        fn readFire(
            tx: *db.Transaction,
            arena: Allocator,
            id: []const u8,
            occurrence: i64,
        ) db.DatabaseError!?planner.Fire {
            const row = (try Rows.read(2, tx, arena,
                \\SELECT outcome, run_id FROM flows_trigger_fires
                \\  WHERE trigger_id = ?1 AND occurrence_at_ms = ?2
            , &.{ .{ .text = id }, .{ .integer = occurrence } })) orelse return null;
            const status = try Rows.optionalText(row[0]);
            const outcome = if (status) |name|
                std.meta.stringToEnum(planner.Outcome, name) orelse return error.Schema
            else
                null;
            return .{
                .outcome = outcome,
                .run_id = try Rows.optionalText(row[1]),
            };
        }

        fn apply(tx: *db.Transaction, id: []const u8, write_: planner.Write) db.DatabaseError!void {
            const key: db.Value = .{ .text = id };
            const count = switch (write_) {
                .set_outcome => |value| blk: {
                    const base =
                        "UPDATE flows_trigger_fires SET outcome = ?3 WHERE trigger_id = ?1 AND occurrence_at_ms = ?2";
                    const condition = " AND (outcome IS NULL OR outcome = 'buffered')";
                    const sql = if (value.while_open) base ++ condition else base;
                    const outcome: db.Value = .{ .text = @tagName(value.outcome) };
                    const args = [_]db.Value{ key, .{ .integer = value.occurrence }, outcome };
                    break :blk try tx.execute(sql, &args, null);
                },
                .set_run_id => |value| try tx.execute(
                    "UPDATE flows_trigger_fires SET run_id = ?3 WHERE trigger_id = ?1 AND occurrence_at_ms = ?2",
                    &.{ key, .{ .integer = value.occurrence }, .{ .text = value.run_id } },
                    null,
                ),
                .release_reservation => |value| blk: {
                    const args = [_]db.Value{
                        key, .{ .text = value.expected }, Rows.text(value.active_run_id), Rows.instant(value.pending),
                    };
                    break :blk try tx.execute(
                        \\UPDATE flows_triggers SET active_run_id = ?3, active_claimed_at_ms = NULL, pending_at_ms = ?4
                        \\  WHERE trigger_id = ?1 AND active_run_id = ?2
                    , &args, null);
                },
                .advance_cursor => |instant| try tx.execute(
                    \\UPDATE flows_triggers SET last_fired_at_ms = MAX(COALESCE(last_fired_at_ms, ?2), ?2)
                    \\  WHERE trigger_id = ?1
                , &.{ key, .{ .integer = instant } }, null),
                .set_pending => |instant| try tx.execute(
                    "UPDATE flows_triggers SET pending_at_ms = ?2 WHERE trigger_id = ?1",
                    &.{ key, .{ .integer = instant } },
                    null,
                ),
                .reserve => |value| try tx.execute(
                    "UPDATE flows_triggers SET active_run_id = ?2, active_claimed_at_ms = ?3 WHERE trigger_id = ?1",
                    &.{ key, .{ .text = value.reservation_id }, .{ .integer = value.claimed_at } },
                    null,
                ),
            };
            if (count == 1) return;
            if (count == 0 and write_ == .set_outcome and write_.set_outcome.while_open) return;
            return error.Schema;
        }

        const Settlement = struct {
            input: Result,
            state: State = .{},

            fn write(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
                const op: *Settlement = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
                op.state.refusal = null;
                var scratch = std.heap.ArenaAllocator.init(tx.writer.allocator);
                defer scratch.deinit();
                const arena = scratch.allocator();
                const input = op.input;
                const result = input.result;
                const snapshot = (try readSnapshot(tx, arena, input.trigger_id)) orelse {
                    return op.state.reject(error.UnknownTrigger);
                };
                const maybe = try readFire(tx, arena, input.trigger_id, result.occurrence);
                planner.checkResult(result, maybe, snapshot.active_run_id) catch |err| return op.state.reject(err);
                const current = maybe orelse return error.Schema;
                if (result.outcome != .launched and result.outcome == current.outcome) return;
                const prior_run = if (current.outcome == .launched) current.run_id else null;
                const owner = if (current.outcome == .launched)
                    prior_run
                else
                    result.reservation_id orelse result.run_id orelse snapshot.active_run_id;
                const run = result.run_id orelse prior_run;
                const runtime_id = if (planner.isReservation(run)) null else run;
                const id: db.Value = .{ .text = input.trigger_id };
                const instant: db.Value = .{ .integer = result.occurrence };
                const status: db.Value = .{ .text = @tagName(result.outcome) };
                const updated = try tx.execute(
                    \\UPDATE flows_trigger_fires SET outcome = ?3, run_id = ?4, error = ?5
                    \\  WHERE trigger_id = ?1 AND occurrence_at_ms = ?2
                , &.{ id, instant, status, Rows.text(runtime_id), Rows.text(input.detail) }, null);
                if (updated != 1) return error.Schema;
                const launch_args = [_]db.Value{
                    id, instant, Rows.text(result.run_id), Rows.text(result.reservation_id),
                };
                const advanced = if (result.outcome == .launched) try tx.execute(
                    \\UPDATE flows_triggers
                    \\  SET last_fired_at_ms = MAX(COALESCE(last_fired_at_ms, ?2), ?2),
                    \\      active_run_id = ?3, active_claimed_at_ms = NULL
                    \\  WHERE trigger_id = ?1 AND active_run_id = ?4
                , &launch_args, null) else try tx.execute(
                    \\UPDATE flows_triggers
                    \\  SET last_fired_at_ms = MAX(COALESCE(last_fired_at_ms, ?2), ?2),
                    \\      active_run_id = CASE WHEN active_run_id = ?3 THEN NULL ELSE active_run_id END,
                    \\      active_claimed_at_ms = CASE WHEN active_run_id = ?3 THEN NULL ELSE active_claimed_at_ms END
                    \\  WHERE trigger_id = ?1
                , &.{ id, instant, Rows.text(owner) }, null);
                if (advanced != 1) return error.Schema;
            }
        };

        const Recover = struct {
            arena: *std.heap.ArenaAllocator,
            id: []const u8,
            now: i64,
            run_id: ?[]const u8 = null,
            state: State = .{},

            fn write(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
                const op: *Recover = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
                _ = op.arena.reset(.free_all);
                op.run_id = null;
                op.state.refusal = null;
                const arena = op.arena.allocator();
                var snapshot = (try readSnapshot(tx, arena, op.id)) orelse {
                    return op.state.reject(error.UnknownTrigger);
                };
                if (snapshot.active_run_id) |held| {
                    if (planner.reservationOccurrence(held)) |instant| {
                        snapshot.active_fire = try readFire(tx, arena, op.id, instant);
                    }
                }
                switch (planner.lease(snapshot, op.now)) {
                    .idle => {},
                    .held => |id| op.run_id = id,
                    .expired => |lease| {
                        try apply(tx, op.id, .{ .release_reservation = .{
                            .expected = lease.expected,
                            .active_run_id = lease.recovered,
                            .pending = lease.pending orelse snapshot.pending,
                        } });
                        if (lease.dropped) |instant| try apply(tx, op.id, .{ .set_outcome = .{
                            .occurrence = instant,
                            .outcome = .skipped,
                            .while_open = true,
                        } });
                        op.run_id = lease.recovered;
                    },
                }
            }
        };

        const Compensation = struct {
            input: Restore,
            state: State = .{},

            fn write(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
                const op: *Compensation = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
                op.state.refusal = null;
                var scratch: std.heap.ArenaAllocator = .init(tx.writer.allocator);
                defer scratch.deinit();
                const arena = scratch.allocator();
                const input = op.input;
                const snapshot = (try readSnapshot(tx, arena, input.trigger_id)) orelse
                    return op.state.reject(error.UnknownTrigger);
                const held = snapshot.active_run_id orelse return op.state.reject(error.StaleOwner);
                if (!std.mem.eql(u8, held, input.reservation_id) or
                    planner.reservationOccurrence(held) != input.occurrence)
                    return op.state.reject(error.StaleOwner);
                const fire = (try readFire(tx, arena, input.trigger_id, input.occurrence)) orelse
                    return op.state.reject(error.StaleOwner);
                if (fire.outcome != null and fire.outcome != .buffered) return op.state.reject(error.StaleOwner);
                var predecessor: ?[]const u8 = null;
                if (fire.run_id) |run| {
                    if (!planner.isReservation(run)) {
                        const row = try Rows.read(1, tx, arena,
                            \\SELECT run_id FROM flows_trigger_fires
                            \\ WHERE trigger_id = ?1 AND run_id = ?2 AND outcome = 'launched' LIMIT 1
                        , &.{ .{ .text = input.trigger_id }, .{ .text = run } });
                        if (row != null) predecessor = run;
                    }
                }
                if (planner.displaced(snapshot.pending, input.occurrence)) |dropped| {
                    try apply(tx, input.trigger_id, .{ .set_outcome = .{
                        .occurrence = dropped,
                        .outcome = .skipped,
                        .while_open = true,
                    } });
                }
                try apply(tx, input.trigger_id, .{ .release_reservation = .{
                    .expected = input.reservation_id,
                    .active_run_id = predecessor,
                    .pending = @max(input.occurrence, snapshot.pending orelse input.occurrence),
                } });
            }
        };
    };
}
