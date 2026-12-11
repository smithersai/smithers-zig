//! SQLite persistence for host wake times, watermarks, and fenced round leases.
const std = @import("std");
const db = @import("../database.zig");
const common = @import("common.zig");
const host = @import("host.zig");
const support = @import("store_support.zig");
const Error = common.Error;

pub const SqlStore = struct {
    writer: *db.DurableWriter,
    clock: common.Clock,

    pub fn initialize(store: SqlStore) Error!void {
        if (store.writer.client.dialect != .sqlite) return error.Store;
        const Initialize = struct {
            fn run(_: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
                _ = try tx.execute(
                    \\CREATE TABLE IF NOT EXISTS flows_scheduler_lineage (
                    \\  host TEXT PRIMARY KEY NOT NULL,
                    \\  generation INTEGER NOT NULL CHECK (generation >= 0),
                    \\  lease_until_ms INTEGER,
                    \\  watermark_ms INTEGER,
                    \\  wake_at_ms INTEGER NOT NULL,
                    \\  failures INTEGER NOT NULL CHECK (failures BETWEEN 0 AND 31)
                    \\)
                , &.{}, null);
            }
        };
        store.writer.write(.{ .context = null, .run = Initialize.run }) catch |err| return support.mapError(err);
    }

    pub fn service(store: *const SqlStore) host.RoundStore {
        return .{ .context = @constCast(store), .claim = claim, .renew = renew, .settle = settle };
    }

    fn claim(context: ?*anyopaque, io: std.Io, name: []const u8, at: i64, duration: u32) Error!host.Claim {
        const store = try fromContext(context, io, name, at);
        if (duration < 3) return error.InvalidOptions;
        var request: Operation = .{ .clock = store.clock, .name = name, .observed = at, .kind = .{ .claim = duration } };
        try request.state.write(store.writer, .{ .context = &request, .run = Operation.run });
        return request.claimed orelse error.Store;
    }

    fn renew(context: ?*anyopaque, io: std.Io, name: []const u8, fence: u64, at: i64, duration: u32) Error!i64 {
        const store = try fromContext(context, io, name, at);
        if (duration < 3) return error.InvalidOptions;
        var request: Operation = .{
            .clock = store.clock,
            .name = name,
            .observed = at,
            .generation = try generation(fence),
            .kind = .{ .renew = duration },
        };
        try request.state.write(store.writer, .{ .context = &request, .run = Operation.run });
        return request.renewed orelse error.Store;
    }

    fn settle(context: ?*anyopaque, io: std.Io, name: []const u8, fence: u64, at: i64, checkpoint: host.Checkpoint) Error!void {
        const store = try fromContext(context, io, name, at);
        if (!host.validInstant(checkpoint.wake_at_ms) or checkpoint.wake_at_ms <= at) return error.InvalidOptions;
        if (checkpoint.watermark) |mark| if (!host.validInstant(mark)) return error.InvalidOptions;
        var request: Operation = .{
            .clock = store.clock,
            .name = name,
            .observed = at,
            .generation = try generation(fence),
            .kind = .{ .settle = checkpoint },
        };
        try request.state.write(store.writer, .{ .context = &request, .run = Operation.run });
    }

    fn fromContext(context: ?*anyopaque, io: std.Io, name: []const u8, at: i64) Error!*const SqlStore {
        try io.checkCancel();
        if (!support.validId(name) or !host.validInstant(at)) return error.InvalidOptions;
        const store: *const SqlStore = @ptrCast(@alignCast(context orelse return error.Store));
        if (store.writer.client.dialect != .sqlite) return error.Store;
        return store;
    }

    fn generation(fence: u64) Error!i64 {
        if (fence == 0) return error.InvalidOptions;
        return std.math.cast(i64, fence) orelse error.InvalidOptions;
    }
};

const Entry = struct {
    generation: i64,
    lease_until_ms: ?i64,
    watermark: ?i64,
    wake_at_ms: i64,
    failures: u5,

    fn read(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const result: *?Entry = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (result.* != null or fields.len != 5 or fields[0].value != .integer or fields[3].value != .integer or
            fields[4].value != .integer) return error.Schema;
        const wake = fields[3].value.integer;
        const fence = fields[0].value.integer;
        if (!host.validInstant(wake) or fence < 0) return error.Schema;
        result.* = .{
            .generation = fence,
            .lease_until_ms = try instant(fields[1].value),
            .watermark = try instant(fields[2].value),
            .wake_at_ms = wake,
            .failures = std.math.cast(u5, fields[4].value.integer) orelse return error.Schema,
        };
    }

    fn instant(value: db.Value) db.DatabaseError!?i64 {
        return switch (value) {
            .null => null,
            .integer => |millis| if (host.validInstant(millis)) millis else error.Schema,
            else => error.Schema,
        };
    }
};

const Operation = struct {
    state: support.State(db) = .{},
    clock: common.Clock,
    name: []const u8,
    observed: i64,
    generation: i64 = 0,
    kind: union(enum) { claim: u32, renew: u32, settle: host.Checkpoint },
    claimed: ?host.Claim = null,
    renewed: ?i64 = null,

    fn run(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
        const self: *Operation = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        self.state.refusal = null;
        self.claimed = null;
        self.renewed = null;
        const current = self.clock.now(self.clock.context, tx.writer.io);
        if (!host.validInstant(current)) return self.state.reject(error.InvalidOptions);
        const at = @max(self.observed, current);
        switch (self.kind) {
            .claim => |duration| try self.acquire(tx, at, duration),
            .renew => |duration| try self.extend(tx, at, duration),
            .settle => |checkpoint| try self.commit(tx, at, checkpoint),
        }
    }

    fn acquire(self: *Operation, tx: *db.Transaction, at: i64, duration: u32) db.DatabaseError!void {
        const name: db.Value = .{ .text = self.name };
        _ = try tx.execute(
            "INSERT INTO flows_scheduler_lineage (host,generation,lease_until_ms,watermark_ms,wake_at_ms,failures) " ++
                "VALUES (?,0,NULL,NULL,?,0) ON CONFLICT(host) DO NOTHING",
            &.{ name, .{ .integer = at } },
            null,
        );
        var found: ?Entry = null;
        _ = try tx.execute(
            "SELECT generation,lease_until_ms,watermark_ms,wake_at_ms,failures FROM flows_scheduler_lineage WHERE host = ?",
            &.{name},
            .{ .context = &found, .row = Entry.read },
        );
        const entry = found orelse return error.Schema;
        const ready_at = @max(entry.lease_until_ms orelse 0, entry.wake_at_ms);
        if (ready_at > at) {
            self.claimed = .{ .wait_until_ms = ready_at };
            return;
        }
        const next = std.math.add(i64, entry.generation, 1) catch return error.Schema;
        const until = host.after(at, duration);
        if (until <= at) return self.state.reject(error.InvalidOptions);
        const changed = try tx.execute(
            "UPDATE flows_scheduler_lineage SET generation = ?, lease_until_ms = ? WHERE host = ? AND generation = ?",
            &.{ .{ .integer = next }, .{ .integer = until }, name, .{ .integer = entry.generation } },
            null,
        );
        if (changed != 1) return error.Schema;
        self.claimed = .{ .owned = .{
            .generation = @intCast(next),
            .until_ms = until,
            .watermark = entry.watermark,
            .failures = entry.failures,
        } };
    }

    fn extend(self: *Operation, tx: *db.Transaction, at: i64, duration: u32) db.DatabaseError!void {
        const until = host.after(at, duration);
        if (until <= at) return self.state.reject(error.InvalidOptions);
        const changed = try tx.execute(
            "UPDATE flows_scheduler_lineage SET lease_until_ms = ?1 WHERE host = ?2 AND generation = ?3 " ++
                "AND lease_until_ms > ?4 AND lease_until_ms < ?1",
            &.{ .{ .integer = until }, .{ .text = self.name }, .{ .integer = self.generation }, .{ .integer = at } },
            null,
        );
        if (changed != 1) return self.state.reject(error.StaleOwner);
        self.renewed = until;
    }

    fn commit(self: *Operation, tx: *db.Transaction, at: i64, checkpoint: host.Checkpoint) db.DatabaseError!void {
        const watermark: db.Value = if (checkpoint.watermark) |value| .{ .integer = value } else .null;
        const changed = try tx.execute(
            "UPDATE flows_scheduler_lineage SET lease_until_ms = NULL, watermark_ms = ?1, wake_at_ms = ?2, failures = ?3 " ++
                "WHERE host = ?4 AND generation = ?5 AND lease_until_ms > ?6 AND (watermark_ms IS NULL OR watermark_ms <= ?1)",
            &.{
                watermark,                       .{ .integer = checkpoint.wake_at_ms }, .{ .integer = checkpoint.failures }, .{ .text = self.name },
                .{ .integer = self.generation }, .{ .integer = at },
            },
            null,
        );
        if (changed != 1) return self.state.reject(error.StaleOwner);
    }
};
