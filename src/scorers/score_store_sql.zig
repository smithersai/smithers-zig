//! SQL scorer observations on the pinned schema, with atomic job claims.
const std = @import("std");
const db = @import("../database.zig");
const journal = @import("../journal.zig");
const bounded = @import("../bounded_json.zig");
const canonical = @import("../canonical.zig");
const common = @import("common.zig");
const model = @import("score_store.zig");
const migrations = @import("score_migrations.zig");
const text = @import("text.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;
const Error = model.Error;
const Column = db.Value;

const columns = "id, kind, target_step_key, scorer_key, value, reason, failure_code, metadata_json, at_ms";
const target_filter = " WHERE target_step_key = ?1 AND scorer_key = COALESCE(?2, scorer_key)";
const marker = "[REDACTED]";

pub const SqlScoreStore = struct {
    writer: *db.DurableWriter,
    redactor: journal.Redactor,

    const vtable: model.Store.VTable = .{
        .record = record,
        .observations = observations,
        .aggregate = aggregate,
        .prune = prune,
    };

    pub fn initialize(store: SqlScoreStore) Error!void {
        migrations.run(store.writer) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |cause| return cause,
            else => return error.Store,
        };
    }

    pub fn service(store: *const SqlScoreStore) model.Store {
        return .{ .context = store, .vtable = &vtable };
    }

    fn record(context: ?*const anyopaque, io: Io, identity: ?[]const u8, observation: model.Observation) Error!bool {
        const store = try binding(context);
        try io.checkCancel();
        if (identity) |job| {
            if (job.len > model.max_identity_bytes or !model.validText(job)) return error.InvalidRequest;
            if ((text.trim(job) orelse return error.InvalidRequest).len == 0) return error.InvalidRequest;
        }
        try observation.validate();
        const original = observation.reason();
        if (original) |reason| if (reason.len > model.max_reason_bytes) return error.InvalidObservation;
        var scratch: std.heap.ArenaAllocator = .init(store.writer.allocator);
        defer scratch.deinit();
        const arena = scratch.allocator();
        var operation: Insert = .{
            .identity = identity,
            .observation = observation,
            .reason = if (original) |reason| try store.redactReason(arena, reason) else null,
            .meta = switch (observation.value) {
                .inconclusive => null,
                .score => |scored| if (scored.meta) |meta| try store.encodeMeta(arena, meta) else null,
            },
        };
        try io.checkCancel();
        store.writer.write(.{ .context = &operation, .run = Insert.run }) catch |err| return sqlError(err);
        return operation.created;
    }

    fn redactReason(store: SqlScoreStore, arena: Allocator, reason: []const u8) Error![]const u8 {
        var result = reason;
        for (0..2) |_| {
            const scrubbed = store.redactor.apply(arena, .{ .string = result }, model.max_metadata_bytes) catch |err| switch (err) {
                error.Canceled, error.OutOfMemory => |cause| return cause,
                else => return marker,
            };
            if (scrubbed != .string or !model.validText(scrubbed.string)) return marker;
            var end = @min(scrubbed.string.len, model.max_reason_bytes);
            while (end < scrubbed.string.len and scrubbed.string[end] & 0xc0 == 0x80) end -= 1;
            result = scrubbed.string[0..end];
        }
        if (reason.len != 0 and result.len == 0) return marker;
        return result;
    }

    fn encodeMeta(store: SqlScoreStore, arena: Allocator, value: Json) Error![]const u8 {
        var admitted = try bounded.admit(arena, value, .{
            .max_depth = 1000,
            .max_members = std.math.maxInt(usize),
            .max_nodes = std.math.maxInt(usize),
        }, .{});
        defer admitted.deinit();
        if (admitted == .refused) return error.InvalidObservation;
        const encoded = canonical.serialize(arena, admitted.ok.value) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidObservation,
        };
        defer arena.free(encoded);
        return journal.redactJsonString(arena, store.redactor, encoded, .{
            .input_bytes = encoded.len,
            .output_bytes = model.max_metadata_bytes,
            .walk_budget = encoded.len,
        }) catch |err| switch (err) {
            error.Canceled, error.OutOfMemory => |cause| return cause,
            error.RedactionLimitExceeded => error.InvalidObservation,
        };
    }

    fn observations(context: ?*const anyopaque, allocator: Allocator, io: Io, selection: model.Selection, page: model.Page, detail: ?*?model.DecodeFailure) Error!model.Rows {
        const store = try binding(context);
        try io.checkCancel();
        try page.validate();
        try validateSelection(selection);
        var result: model.Rows = .{ .arena = .init(allocator) };
        errdefer result.deinit();
        var reader: Read = .{ .arena = result.arena.allocator(), .detail = detail };
        const sql = db.bindSql("SELECT " ++ columns ++ " FROM flows_scores" ++ target_filter ++
            " AND (CAST(?3 AS BIGINT) IS NULL OR at_ms < ?3) ORDER BY at_ms, id LIMIT ?4 OFFSET ?5", store.writer.client.dialect);
        const args: []const Column = &.{
            .{ .text = selection.target_step_key },                      optionalText(selection.scorer_key),
            if (page.before) |before| .{ .integer = before } else .null, .{ .integer = @intCast(page.limit) },
            .{ .integer = @intCast(page.offset) },
        };
        store.writer.query(sql, args, .{ .context = &reader, .row = Read.row }) catch |err| return readError(err);
        result.items = reader.items.items;
        return result;
    }

    fn aggregate(context: ?*const anyopaque, io: Io, selection: model.Selection) Error!?model.Aggregate {
        const store = try binding(context);
        try io.checkCancel();
        try validateSelection(selection);
        var result: ?model.Aggregate = null;
        const query = "SELECT count(*) FILTER (WHERE kind = 'score'), avg(value) FILTER (WHERE kind = 'score'), " ++
            "min(value) FILTER (WHERE kind = 'score'), count(*) FILTER (WHERE kind = 'inconclusive') FROM flows_scores" ++ target_filter;
        store.writer.query(db.bindSql(query, store.writer.client.dialect), &.{
            .{ .text = selection.target_step_key }, optionalText(selection.scorer_key),
        }, .{ .context = &result, .row = readAggregate }) catch |err| return readError(err);
        const recorded = result orelse return error.Store;
        return if (recorded.count == 0 and recorded.inconclusive == 0) null else recorded;
    }

    fn prune(context: ?*const anyopaque, io: Io, older_than: i64) Error!model.Pruned {
        const store = try binding(context);
        try io.checkCancel();
        if (@abs(older_than) > common.max_safe_integer) return error.InvalidRequest;
        var operation: Prune = .{ .older_than = older_than };
        store.writer.write(.{ .context = &operation, .run = Prune.run }) catch |err| return sqlError(err);
        return operation.counts;
    }
};

fn binding(context: ?*const anyopaque) Error!*const SqlScoreStore {
    return @ptrCast(@alignCast(context orelse return error.Store));
}

fn validateSelection(selection: model.Selection) Error!void {
    if (!model.validText(selection.target_step_key)) return error.InvalidRequest;
    if (selection.scorer_key) |scorer| if (!model.validText(scorer)) return error.InvalidRequest;
}

const Insert = struct {
    identity: ?[]const u8,
    observation: model.Observation,
    reason: ?[]const u8,
    meta: ?[]const u8,
    created: bool = false,

    fn run(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
        const op: *Insert = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
        op.created = false;
        const dialect = tx.writer.client.dialect;
        const at: Column = .{ .integer = op.observation.at };
        if (op.identity) |identity| {
            const claim = db.bindSql("INSERT INTO flows_score_jobs (identity, created_at_ms) VALUES (?1, ?2) ON CONFLICT (identity) DO NOTHING", dialect);
            const changes = try tx.execute(claim, &.{ .{ .text = identity }, at }, null);
            if (changes == 0) return;
            if (changes != 1) return error.UnknownDatabaseFailure;
        }
        const input = op.observation;
        const insert = db.bindSql("INSERT INTO flows_scores (kind, target_step_key, scorer_key, value, reason, failure_code, metadata_json, at_ms) " ++
            "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)", dialect);
        const changed = try tx.execute(insert, &.{
            .{ .text = @tagName(input.value) },                                         .{ .text = input.target_step_key }, .{ .text = input.scorer_key },
            if (input.value == .score) .{ .real = input.value.score.score } else .null, optionalText(op.reason),            if (input.value == .inconclusive) .{ .text = @tagName(input.value.inconclusive.code) } else .null,
            optionalText(op.meta),                                                      at,
        }, null);
        if (changed != 1) return error.UnknownDatabaseFailure;
        op.created = true;
    }
};

const Prune = struct {
    older_than: i64,
    counts: model.Pruned = .{},

    fn run(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
        const op: *Prune = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
        const dialect = tx.writer.client.dialect;
        const args: []const Column = &.{.{ .integer = op.older_than }};
        const scores = try tx.execute(db.bindSql("DELETE FROM flows_scores WHERE at_ms < ?1", dialect), args, null);
        const jobs = try tx.execute(db.bindSql("DELETE FROM flows_score_jobs WHERE created_at_ms < ?1", dialect), args, null);
        op.counts = .{ .observations = scores, .jobs = jobs };
    }
};

const Read = struct {
    arena: Allocator,
    detail: ?*?model.DecodeFailure,
    items: std.ArrayList(model.Observation) = .empty,

    fn row(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const reader: *Read = @ptrCast(@alignCast(context orelse return error.Schema));
        if (fields.len != 9 or fields[0].value != .integer) return error.Schema;
        const id = fields[0].value.integer;
        const observation = reader.decode(fields) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidMetadata => return reader.fail(id, .invalid_metadata),
            error.InvalidObservation => return reader.fail(id, .invalid_observation),
        };
        try reader.items.append(reader.arena, observation);
    }

    fn decode(reader: *Read, row_fields: []const db.Field) (Allocator.Error || error{ InvalidObservation, InvalidMetadata })!model.Observation {
        const field = struct {
            fn string(column: Column) error{InvalidObservation}![]const u8 {
                if (column != .text) return error.InvalidObservation;
                return column.text;
            }

            fn optional(column: Column) error{InvalidObservation}!?[]const u8 {
                return if (column == .null) null else try string(column);
            }
        };
        const kind = try field.string(row_fields[1].value);
        const target = try field.string(row_fields[2].value);
        const scorer = try field.string(row_fields[3].value);
        const reason = try field.optional(row_fields[5].value);
        if (row_fields[8].value != .integer) return error.InvalidObservation;
        var observation: model.Observation = .{
            .target_step_key = target,
            .scorer_key = scorer,
            .at = row_fields[8].value.integer,
            .value = undefined,
        };
        if (std.mem.eql(u8, kind, "score")) {
            const score = number(row_fields[4].value) orelse return error.InvalidObservation;
            const raw = try field.optional(row_fields[7].value);
            const meta = if (raw) |json| (canonical.parseLegacyDocument(reader.arena, json, .{
                .max_bytes = json.len,
                .max_depth = canonical.max_depth,
            }) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.InvalidMetadata,
            }).value else null;
            observation.value = .{ .score = .{
                .score = score,
                .reason = if (reason) |value| try reader.arena.dupe(u8, value) else null,
                .meta = meta,
            } };
        } else if (std.mem.eql(u8, kind, "inconclusive")) {
            const code = try field.string(row_fields[6].value);
            observation.value = .{ .inconclusive = .{
                .reason = try reader.arena.dupe(u8, reason orelse return error.InvalidObservation),
                .code = std.meta.stringToEnum(common.Code, code) orelse return error.InvalidObservation,
            } };
        } else return error.InvalidObservation;
        observation.validate() catch return error.InvalidObservation;
        observation.target_step_key = try reader.arena.dupe(u8, target);
        observation.scorer_key = try reader.arena.dupe(u8, scorer);
        return observation;
    }

    fn fail(reader: *const Read, id: i64, code: @FieldType(model.DecodeFailure, "code")) db.DatabaseError {
        if (reader.detail) |detail| detail.* = .{ .row_id = id, .code = code };
        return error.Schema;
    }
};

fn readAggregate(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
    const result: *?model.Aggregate = @ptrCast(@alignCast(context orelse return error.Schema));
    if (result.* != null or fields.len != 4 or fields[0].value != .integer or fields[3].value != .integer) return error.Schema;
    const count = std.math.cast(u64, fields[0].value.integer) orelse return error.Schema;
    const inconclusive = std.math.cast(u64, fields[3].value.integer) orelse return error.Schema;
    const mean = number(fields[1].value);
    const min = number(fields[2].value);
    if (count != 0 and (!common.validScore(mean orelse return error.Schema) or !common.validScore(min orelse return error.Schema))) return error.Schema;
    result.* = .{ .count = count, .inconclusive = inconclusive, .mean = mean, .min = min };
}

fn number(value: Column) ?f64 {
    return switch (value) {
        .integer => |integer| @floatFromInt(integer),
        .real => |real| real,
        else => null,
    };
}

fn optionalText(value: ?[]const u8) Column {
    return if (value) |string| .{ .text = string } else .null;
}

fn sqlError(err: db.DatabaseError) Error {
    return switch (err) {
        error.Constraint => error.Constraint,
        else => readError(err),
    };
}

fn readError(err: db.DatabaseError) Error {
    return switch (err) {
        error.Canceled, error.OutOfMemory => |cause| cause,
        else => error.Store,
    };
}
