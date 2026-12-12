//! SQLite open-wait checks and atomic deferred lifecycle receipts.
const std = @import("std");
const db = @import("../database.zig");
const crypto = @import("../crypto.zig");
const json = @import("../rpc/json.zig");
const journal_model = @import("../journal/model.zig");
const journal_rows = @import("../journal/sqlite_rows.zig");
const execution = @import("execution_object.zig");
const inbox = @import("execution_inbox.zig");
const routing = @import("routing.zig");
const reader = @import("routing_sql.zig");
const model = @import("routing_sql_write_model.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Error = inbox.Error;
const max_question_bytes = 512 * 1024;
const max_stored_value_bytes = 8 * 1024 * 1024;

pub const Evidence = struct {
    address: inbox.Address,
    completed_at_ms: i64,
    exit_digest: [64]u8,
    metadata_digest: ?[64]u8,
};

pub const Journal = struct {
    context: ?*const anyopaque,
    /// Append the lifecycle record through the caller's transaction.
    append: *const fn (?*const anyopaque, *db.Transaction, Allocator, Evidence) db.DatabaseError!void,
};

pub const SqliteInbox = struct {
    writer: *db.DurableWriter,
    scope: model.Scope,
    clock: execution.Clock,
    digest: crypto.Digest,
    journal: Journal,

    pub fn service(store: *const SqliteInbox) inbox.Store {
        return .{ .context = @constCast(store), .waiting = waiting, .put = put };
    }

    fn waiting(context: ?*anyopaque, allocator: Allocator, io: Io, id: []const u8) Error!?[]u8 {
        const store = try checked(context, io, id);
        // A rollback-journal commit can deny a SELECT on a peer connection.
        // Retry the whole observation, discarding any partial projection.
        const retry = store.writer.retry;
        const attempts = @max(retry.max_attempts, 1);
        const max_delay = @max(retry.max_delay_ms, 1);
        var delay = @min(@max(retry.delay_ms, 1), max_delay);
        for (0..attempts) |attempt| {
            try io.checkCancel();
            var row: Waiting = .{ .allocator = allocator, .source = store.scope.source };
            defer if (row.token) |token| allocator.free(token);
            store.writer.query(
                \\SELECT s.source, f.waiting_token
                \\FROM flows_run_source s LEFT JOIN flows_runs f ON f.run_id=?1 AND f.waiting_reason='approval'
                \\WHERE s.singleton=1
            , &.{model.text(id)}, .{ .context = &row, .row = Waiting.read }) catch |err| {
                if (err == error.Busy and attempt + 1 < attempts) {
                    try io.sleep(.fromMilliseconds(delay), .awake);
                    delay = @min(delay *| 2, max_delay);
                    continue;
                }
                if (err == error.Busy) std.log.scoped(.cloudflare_execution_inbox).debug("waiting-token read exhausted SQLite retries", .{});
                if (err == error.Constraint and row.changed) return error.InputSourceChanged;
                return sqlError(err);
            };
            if (!row.found) return error.InvalidInputState;
            const token = row.token;
            row.token = null;
            return token;
        }
        return error.InputUnavailable;
    }

    fn put(context: ?*anyopaque, allocator: Allocator, io: Io, delivery: inbox.Delivery) Error!inbox.Status {
        const store = try checked(context, io, delivery.address.execution_id);
        if (!inbox.validAddress(delivery.address)) return error.InvalidInputState;
        const encoded = switch (delivery.value) {
            .signal => inbox.signal_exit,
            .answer => |answer| answer: {
                if (inbox.taskFromDeferred(delivery.address.deferred_name) == null or
                    !try inbox.exactToken(allocator, delivery.address, answer.token))
                    return .not_waiting;
                try validateExit(allocator, answer.json);
                break :answer answer.json;
            },
        };
        try io.checkCancel();
        var request: Operation = .{ .store = store, .delivery = delivery, .encoded = encoded };
        store.writer.write(.{ .context = &request, .run = Operation.run }) catch |err| {
            if (request.outcome != null and
                (err == error.DatabaseIo or err == error.RollbackFailed or err == error.UnknownDatabaseFailure))
                return error.InputCommitUncertain;
            if (err != error.RollbackFailed) if (request.failure) |failure| return failure;
            return sqlError(err);
        };
        return request.outcome orelse error.InputUnavailable;
    }

    fn checked(context: ?*anyopaque, io: Io, id: []const u8) Error!*const SqliteInbox {
        try io.checkCancel();
        const store: *const SqliteInbox = @ptrCast(@alignCast(context orelse return error.InputUnavailable));
        if (store.writer.client.dialect != .sqlite) return error.InputUnavailable;
        if (!routing.identifier(id) or !reader.validSource(&store.scope.source) or
            !routing.identifier(store.scope.execution_id) or store.scope.related.len > routing.max_routes) return error.InvalidInputState;
        if (std.mem.eql(u8, store.scope.execution_id, id)) return store;
        for (store.scope.related) |authorized| if (std.mem.eql(u8, authorized, id)) return store;
        return error.InputScopeMismatch;
    }
};

const Waiting = struct {
    allocator: Allocator,
    source: [32]u8,
    found: bool = false,
    changed: bool = false,
    token: ?[]u8 = null,

    fn read(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const row: *Waiting = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (row.found or fields.len != 2 or fields[0].value != .text or !reader.validSource(fields[0].value.text))
            return error.InvalidStatement;
        if (!std.mem.eql(u8, fields[0].value.text, &row.source)) {
            row.changed = true;
            return error.Constraint;
        }
        row.found = true;
        switch (fields[1].value) {
            .null => {},
            .text => |token| if (token.len <= inbox.max_waiting_token) {
                row.token = try row.allocator.dupe(u8, token);
            },
            else => return error.InvalidStatement,
        }
    }
};

const Operation = struct {
    store: *const SqliteInbox,
    delivery: inbox.Delivery,
    encoded: []const u8,
    failure: ?Error = null,
    outcome: ?inbox.Status = null,

    fn run(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
        const operation: *Operation = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        operation.failure = null;
        operation.outcome = null;
        const initial = try position(tx);
        if (!std.mem.eql(u8, &initial.source, &operation.store.scope.source))
            return operation.reject(error.InputSourceChanged);
        var arena: std.heap.ArenaAllocator = .init(tx.writer.allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        const address = operation.delivery.address;
        const args: [3]db.Value = .{ model.text(address.flow_name), model.text(address.execution_id), model.text(address.deferred_name) };
        switch (operation.delivery.value) {
            .signal => {
                var match: bool = false;
                _ = try tx.execute("SELECT 1 FROM flows_runs WHERE run_id=?", &.{args[1]}, .{ .context = &match, .row = found });
                if (!match) {
                    operation.outcome = .not_waiting;
                    return;
                }
            },
            .answer => |answer| {
                var gate: Approval = .{ .allocator = scratch, .principal = answer.principal };
                _ = try tx.execute(
                    "SELECT waiting_request FROM flows_runs WHERE run_id=? AND waiting_reason='approval' AND waiting_token=?",
                    &.{ args[1], model.text(answer.token) },
                    .{ .context = &gate, .row = Approval.read },
                );
                if (!gate.allowed) {
                    operation.outcome = .not_waiting;
                    return;
                }
            },
        }
        const clock = operation.store.clock;
        const at = clock.now_ms(clock.context, tx.writer.io);
        if (!validStamp(at)) return operation.reject(error.InvalidInputState);
        const changed = try tx.execute(
            "INSERT INTO flows_deferred_completions (flow_name,execution_id,deferred_name,exit_json,completed_at_ms) " ++
                "VALUES (?,?,?,?,?) ON CONFLICT (flow_name,execution_id,deferred_name) DO NOTHING",
            &(args ++ [_]db.Value{ model.text(operation.encoded), model.time(at) }),
            null,
        );
        if (changed > 1) return error.InvalidStatement;
        var stored: Stored = .{ .digest = operation.store.digest };
        _ = try tx.execute(
            "SELECT exit_json,metadata_json,completed_at_ms FROM flows_deferred_completions WHERE flow_name=? AND execution_id=? AND deferred_name=?",
            &args,
            .{ .context = &stored, .row = Stored.read },
        );
        const completion_at = stored.completed_at_ms orelse return error.InvalidStatement;
        const journal = operation.store.journal;
        try journal.append(journal.context, tx, scratch, .{
            .address = address,
            .completed_at_ms = completion_at,
            .exit_digest = stored.exit_digest,
            .metadata_digest = stored.metadata_digest,
        });
        const final = try position(tx);
        if (!std.mem.eql(u8, &final.source, &initial.source) or final.revision < initial.revision)
            return error.InvalidStatement;
        if (changed == 1 and final.revision == initial.revision) {
            if (initial.revision == json.max_safe_integer) return operation.reject(error.InvalidInputState);
            const updated = try tx.execute("UPDATE flows_run_source SET revision=revision+1 WHERE singleton=1 AND source=? AND revision=?", &.{
                model.text(&initial.source), .{ .integer = @intCast(initial.revision) },
            }, null);
            if (updated != 1) return error.InvalidStatement;
        }
        operation.outcome = if (changed == 1) .completed else .existing;
    }

    fn reject(operation: *Operation, err: Error) db.DatabaseError {
        operation.failure = err;
        return error.Constraint;
    }
};

fn found(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
    const value: *bool = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
    if (value.* or fields.len != 1 or fields[0].value != .integer) return error.InvalidStatement;
    value.* = true;
}

const Approval = struct {
    allocator: Allocator,
    principal: ?[]const u8,
    found: bool = false,
    allowed: bool = false,

    fn read(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const gate: *Approval = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (gate.found or fields.len != 1) return error.InvalidStatement;
        gate.found = true;
        switch (fields[0].value) {
            .null => {
                gate.allowed = true;
                return;
            },
            .text => |request| {
                var document = json.parse(gate.allocator, request, .{ .max_frame = max_question_bytes }) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return error.InvalidStatement,
                };
                defer document.deinit();
                if (document.value != .object) return error.InvalidStatement;
                const principals = document.value.object.get("allowedPrincipals") orelse {
                    gate.allowed = true;
                    return;
                };
                if (principals != .array) return error.InvalidStatement;
                const principal = gate.principal orelse return;
                if (principal.len == 0) return;
                for (principals.array.items) |allowed| {
                    if (allowed != .string) return error.InvalidStatement;
                    if (std.mem.eql(u8, principal, allowed.string)) gate.allowed = true;
                }
            },
            else => return error.InvalidStatement,
        }
    }
};

const Stored = struct {
    digest: crypto.Digest,
    completed_at_ms: ?i64 = null,
    exit_digest: [64]u8 = undefined,
    metadata_digest: ?[64]u8 = null,

    fn read(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const completion: *Stored = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (completion.completed_at_ms != null or fields.len != 3 or fields[0].value != .text or
            fields[2].value != .integer or !validStamp(fields[2].value.integer))
            return error.InvalidStatement;
        completion.exit_digest = try completion.hash(fields[0].value.text);
        completion.metadata_digest = switch (fields[1].value) {
            .null => null,
            .text => |bytes| try completion.hash(bytes),
            else => return error.InvalidStatement,
        };
        completion.completed_at_ms = fields[2].value.integer;
    }

    fn hash(completion: *const Stored, bytes: []const u8) db.DatabaseError![64]u8 {
        if (bytes.len > max_stored_value_bytes) return error.InvalidStatement;
        return completion.digest.digest(bytes) catch error.DatabaseIo;
    }
};

fn validateExit(allocator: Allocator, raw: []const u8) Error!void {
    var document = json.parse(allocator, raw, .{ .max_frame = inbox.max_answer_bytes + 64, .max_depth = 68 }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidInputState,
    };
    defer document.deinit();
    const value = document.value;
    if (value != .object or value.object.count() != 3 or value.object.get("value") == null) return error.InvalidInputState;
    const id = value.object.get("_id") orelse return error.InvalidInputState;
    const tag = value.object.get("_tag") orelse return error.InvalidInputState;
    if (id != .string or tag != .string or !std.mem.eql(u8, id.string, "Exit") or !std.mem.eql(u8, tag.string, "Success"))
        return error.InvalidInputState;
}

fn position(tx: *db.Transaction) db.DatabaseError!routing.Position {
    var state: reader.SourceRead = .{};
    _ = try tx.execute(reader.source_query, &.{}, state.sink());
    return state.position orelse error.InvalidStatement;
}

fn validStamp(value: i64) bool {
    return value >= 0 and value <= json.max_safe_integer;
}

fn sqlError(err: db.DatabaseError) Error {
    return switch (err) {
        error.OutOfMemory, error.Canceled => |host| host,
        error.InvalidStatement, error.Schema => error.InvalidInputState,
        else => error.InputUnavailable,
    };
}

/// The pinned deferred-completed event contains digests, never answer values.
pub const SqliteJournal = struct {
    source: []const u8,

    pub fn service(journal: *const SqliteJournal) Journal {
        return .{ .context = journal, .append = append };
    }

    fn append(context: ?*const anyopaque, tx: *db.Transaction, allocator: Allocator, event: Evidence) db.DatabaseError!void {
        const journal: *const SqliteJournal = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        const address = event.address;
        const key = try std.json.Stringify.valueAlloc(allocator, .{ address.flow_name, address.execution_id, address.deferred_name }, .{});
        defer allocator.free(key);
        const source = try std.fmt.allocPrint(allocator, "{s}:deferred:{s}", .{ journal.source, key });
        defer allocator.free(source);
        _ = journal_model.identifierLength(source) catch return error.InvalidStatement;
        const lineage_key = try std.json.Stringify.valueAlloc(allocator, .{address.execution_id}, .{});
        defer allocator.free(lineage_key);
        const lineage = try std.fmt.allocPrint(allocator, "smithers-journal-lineage/v1:{s}", .{lineage_key});
        defer allocator.free(lineage);
        const payload = try std.json.Stringify.valueAlloc(allocator, .{
            .flowName = address.flow_name,
            .executionId = address.execution_id,
            .deferredName = address.deferred_name,
            .completedAtMs = event.completed_at_ms,
            .exitDigest = &event.exit_digest,
            .metadataDigest = if (event.metadata_digest) |*hash| @as(?[]const u8, hash) else null,
        }, .{});
        defer allocator.free(payload);
        const meta = try std.json.Stringify.valueAlloc(allocator, .{ .lineageId = lineage }, .{});
        defer allocator.free(meta);
        var rows: journal_rows.Rows = .{ .tx = tx };
        _ = rows.append(allocator, .{
            .run_id = address.execution_id,
            .source_id = source,
            .source_seq = 0,
            .dedupe = .identity,
            .emitted_at_ms = @intCast(event.completed_at_ms),
            .event_type = "flows.engine.deferred-completed",
            .payload_json = payload,
            .meta_json = meta,
        }, null) catch |err| {
            if (rows.db_error) |driver| return driver;
            return switch (err) {
                error.OutOfMemory, error.Canceled => |host| host,
                else => error.DatabaseIo,
            };
        };
    }
};
