//! SQL attempt persistence fenced against the run owner in the same write.
const std = @import("std");
const db = @import("database.zig");
const model = @import("attempt_store/model.zig");
const wire = @import("attempt_store/wire.zig");
const statements = @import("attempt_store/statements.zig");

pub const OwnerId = model.OwnerId;
pub const AttemptStoreError = model.AttemptStoreError;
pub const AttemptStoreErrorCode = model.AttemptStoreErrorCode;
pub const Attempt = model.Attempt;
pub const AttemptId = model.AttemptId;
pub const AttemptPatch = model.AttemptPatch;
pub const FinishAttempt = model.FinishAttempt;
pub const Options = model.Options;
pub const PutResult = model.PutResult;
pub const FinishResult = model.FinishResult;
pub const HeartbeatResult = model.HeartbeatResult;
pub const PatchResult = model.PatchResult;
pub const OwnedAttempt = model.OwnedAttempt;
pub const AttemptPage = model.AttemptPage;
pub const ListRunPage = model.ListRunPage;
pub const Cursor = model.Cursor;
pub const JsonValue = model.JsonValue;
pub const RunFence = model.RunFence;
pub const FenceStatus = model.FenceStatus;
pub const NativeRunFence = @import("attempt_store/fence.zig").NativeRunFence;
pub const maximum_checkpoint_bytes = model.maximum_checkpoint_bytes;
pub const maximum_value_bytes = model.maximum_value_bytes;
pub const maximum_list_run_page = model.maximum_list_run_page;
pub const testing = if (@import("builtin").is_test) @import("attempt_store/conformance.zig") else void;

const Allocator = std.mem.Allocator;
const Error = model.AttemptStoreError;

pub const AttemptStore = struct {
    writer: *db.DurableWriter,
    fence: RunFence,
    options: Options,
    configuration: *std.heap.ArenaAllocator,

    pub fn init(writer: *db.DurableWriter, fence: RunFence, options: Options) Error!AttemptStore {
        if (options.in_progress_states.len == 0 or options.in_progress_states.len > 256 or
            options.max_checkpoint_bytes == 0 or options.max_checkpoint_bytes > maximum_checkpoint_bytes)
        {
            return error.InvalidAttempt;
        }
        const arena = try model.createArena(writer.allocator);
        errdefer model.destroyArena(arena);
        const allocator = arena.allocator();
        const names = try allocator.alloc([]const u8, options.in_progress_states.len);
        var bytes: usize = 1 + names.len;
        for (options.in_progress_states, names, 0..) |state, *slot, i| {
            if (!model.validIdentifier(state)) return error.InvalidAttempt;
            const json = @import("bounded_json.zig");
            bytes += json.encodedStringBytes(state, 64 * 1024 - bytes) orelse return error.InvalidAttempt;
            for (names[0..i]) |existing| if (std.mem.eql(u8, existing, state)) return error.InvalidAttempt;
            slot.* = try allocator.dupe(u8, state);
        }
        var policy = options;
        policy.in_progress_states = names;
        return .{ .writer = writer, .fence = fence, .options = policy, .configuration = arena };
    }

    pub fn deinit(store: *AttemptStore) void {
        model.destroyArena(store.configuration);
        store.* = undefined;
    }

    pub fn initialize(store: *const AttemptStore) Error!void {
        store.writer.write(.{ .context = null, .run = statements.initialize }) catch |err| return model.fromDatabase(err);
    }

    pub fn put(store: *const AttemptStore, attempt: Attempt, owner: OwnerId) Error!PutResult {
        return store.putIn(null, attempt, owner);
    }

    /// An explicit transaction keeps this action atomic with the host's other state writes.
    pub fn putIn(store: *const AttemptStore, tx: ?*db.Transaction, attempt: Attempt, owner: OwnerId) Error!PutResult {
        try model.validateOwner(owner);
        var buffer: std.heap.ArenaAllocator = .init(store.writer.allocator);
        defer buffer.deinit();
        const arena = buffer.allocator();
        const row = try wire.Row.prepare(arena, attempt, store.options.max_checkpoint_bytes);
        const result = try store.apply(tx, row.id, try wire.copyOwner(arena, owner), .{ .put = row });
        return result.put;
    }

    pub fn heartbeat(store: *const AttemptStore, id: AttemptId, owner: OwnerId, now: u64, value: ?JsonValue) Error!HeartbeatResult {
        return store.heartbeatIn(null, id, owner, now, value);
    }

    pub fn heartbeatIn(
        store: *const AttemptStore,
        tx: ?*db.Transaction,
        id: AttemptId,
        owner: OwnerId,
        now: u64,
        value: ?JsonValue,
    ) Error!HeartbeatResult {
        try id.validate();
        try model.validateOwner(owner);
        try model.validateBound(now);
        var buffer: std.heap.ArenaAllocator = .init(store.writer.allocator);
        defer buffer.deinit();
        const arena = buffer.allocator();
        const fields = try wire.Fields.prepare(arena, .{ .checkpoint = value }, store.options.max_checkpoint_bytes);
        const result = try store.apply(tx, try wire.copyId(arena, id), try wire.copyOwner(arena, owner), .{
            .heartbeat = .{ .time = now, .checkpoint = fields.checkpoint },
        });
        return result.heartbeat;
    }

    pub fn finish(store: *const AttemptStore, attempt: FinishAttempt, owner: OwnerId) Error!FinishResult {
        return store.finishIn(null, attempt, owner);
    }

    pub fn finishIn(store: *const AttemptStore, tx: ?*db.Transaction, attempt: FinishAttempt, owner: OwnerId) Error!FinishResult {
        try attempt.id.validate();
        try model.validateOwner(owner);
        try model.validateBound(attempt.finished_at_ms);
        if (!model.validIdentifier(attempt.state) or store.inProgress(attempt.state)) return error.InvalidAttempt;
        var buffer: std.heap.ArenaAllocator = .init(store.writer.allocator);
        defer buffer.deinit();
        const arena = buffer.allocator();
        const fields = try wire.Fields.prepare(arena, .{
            .@"error" = attempt.@"error",
            .outcome = attempt.outcome,
            .meta = attempt.meta,
        }, store.options.max_checkpoint_bytes);
        const id = try wire.copyId(arena, attempt.id);
        const result = try store.apply(tx, id, try wire.copyOwner(arena, owner), .{ .finish = .{
            .state = try arena.dupe(u8, attempt.state),
            .time = attempt.finished_at_ms,
            .fields = fields,
        } });
        return result.finish;
    }

    pub fn patch(store: *const AttemptStore, id: AttemptId, delta: AttemptPatch, owner: OwnerId) Error!PatchResult {
        return store.patchIn(null, id, delta, owner);
    }

    pub fn patchIn(store: *const AttemptStore, tx: ?*db.Transaction, id: AttemptId, delta: AttemptPatch, owner: OwnerId) Error!PatchResult {
        try id.validate();
        try model.validateOwner(owner);
        var buffer: std.heap.ArenaAllocator = .init(store.writer.allocator);
        defer buffer.deinit();
        const arena = buffer.allocator();
        const fields = try wire.Fields.prepare(arena, delta, store.options.max_checkpoint_bytes);
        const result = try store.apply(tx, try wire.copyId(arena, id), try wire.copyOwner(arena, owner), .{ .patch = fields });
        return result.patch;
    }

    pub fn get(store: *const AttemptStore, allocator: Allocator, id: AttemptId) Error!?OwnedAttempt {
        try id.validate();
        const arena = try model.createArena(allocator);
        errdefer model.destroyArena(arena);
        var reader: statements.AttemptReader = .{ .allocator = arena.allocator() };
        store.writer.query(statements.selectOne(store.writer.client.dialect), &wire.idBindings(id), reader.sink()) catch |err| {
            return reader.failure orelse model.fromDatabase(err);
        };
        if (reader.rows.items.len == 0) {
            model.destroyArena(arena);
            return null;
        }
        if (reader.rows.items.len != 1) return error.DecodeFailed;
        return .{ .arena = arena, .value = reader.rows.items[0] };
    }

    pub fn listRun(store: *const AttemptStore, allocator: Allocator, run_id: []const u8, page: ?ListRunPage) Error!AttemptPage {
        if (!model.validIdentifier(run_id)) return error.InvalidAttempt;
        const requested = page orelse ListRunPage{};
        if (requested.limit == 0 or requested.limit > maximum_list_run_page) return error.InvalidAttempt;
        var cursor = requested.after;
        if (cursor) |after| {
            if (!model.validIdentifier(after.step_key_digest) or after.attempt < -@as(i64, model.max_safe_integer) or
                after.attempt > model.max_safe_integer) return error.InvalidAttempt;
        }
        const arena = try model.createArena(allocator);
        errdefer model.destroyArena(arena);
        var result: statements.AttemptReader = .{ .allocator = arena.allocator() };
        while (true) {
            const prior = result.rows.items.len;
            statements.list(store.writer, run_id, cursor, requested.limit, result.sink()) catch |err| {
                return result.failure orelse model.fromDatabase(err);
            };
            if (page != null or result.rows.items.len - prior < requested.limit) break;
            const last = result.rows.items[result.rows.items.len - 1].id;
            cursor = .{ .step_key_digest = last.step_key_digest, .attempt = @intCast(last.attempt) };
        }
        return .{ .arena = arena, .rows = result.rows.items };
    }

    fn inProgress(store: *const AttemptStore, state: []const u8) bool {
        for (store.options.in_progress_states) |name| if (std.mem.eql(u8, name, state)) return true;
        return false;
    }

    fn apply(store: *const AttemptStore, tx: ?*db.Transaction, id: AttemptId, owner: OwnerId, write: Write) Error!Result {
        var operation: Operation = .{ .store = store, .id = id, .owner = owner, .change = write };
        const body: db.Body = .{ .context = &operation, .run = Operation.execute };
        if (tx) |transaction| {
            if (transaction.writer != store.writer) return error.Constraint;
            transaction.savepoint(body) catch |err| return operation.failure orelse model.fromDatabase(err);
        } else {
            store.writer.write(body) catch |err| return operation.failure orelse model.fromDatabase(err);
        }
        return operation.result orelse error.Unknown;
    }
};

const Write = union(enum) {
    put: wire.Row,
    heartbeat: struct { time: u64, checkpoint: ?[]const u8 },
    finish: struct { state: []const u8, time: u64, fields: wire.Fields },
    patch: wire.Fields,
};

const Result = union(enum) { put: PutResult, heartbeat: HeartbeatResult, finish: FinishResult, patch: PatchResult };

const Operation = struct {
    store: *const AttemptStore,
    id: AttemptId,
    owner: OwnerId,
    change: Write,
    result: ?Result = null,
    failure: ?Error = null,

    fn execute(ctx: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
        const operation: *Operation = @ptrCast(@alignCast(ctx orelse return error.InvalidStatement));
        operation.result = null;
        operation.failure = null;
        var buffer: std.heap.ArenaAllocator = .init(tx.writer.allocator);
        defer buffer.deinit();
        const arena = buffer.allocator();
        const fence = operation.store.fence;
        const status = try fence.check_fn(fence.context, tx, operation.id.run_id, operation.owner);
        if (status == .corrupt) return operation.corrupt(error.DecodeFailed);
        if (operation.change == .put) {
            operation.result = .{ .put = try operation.put(tx, arena, status) };
            return;
        }
        try operation.revise(tx, arena, status);
    }

    fn corrupt(operation: *Operation, err: Error) db.DatabaseError {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        if (err == error.Canceled) return error.Canceled;
        operation.failure = err;
        return error.InvalidStatement;
    }

    fn put(operation: *Operation, tx: *db.Transaction, arena: Allocator, status: FenceStatus) db.DatabaseError!PutResult {
        if (status == .run_not_found) return .run_not_found;
        if (status != .owned) return .fence_lost;
        const row = operation.change.put;
        const state = try operation.readState(tx, arena) orelse {
            try statements.insert(tx, row);
            return .inserted;
        };
        if (operation.store.options.put_mode == .upsert and operation.store.inProgress(state)) {
            try statements.replace(tx, row);
            return .upserted;
        }
        var reader: statements.RowReader = .{ .allocator = arena };
        _ = tx.execute(statements.selectOne(tx.writer.client.dialect), &wire.idBindings(row.id), reader.sink()) catch |err| {
            return if (reader.failure) |reason| operation.corrupt(reason) else err;
        };
        const stored = reader.found orelse return operation.corrupt(error.Unknown);
        const matches = stored.sameContent(row, arena) catch |err| return operation.corrupt(err);
        return if (matches) .existing_same else .conflict;
    }

    fn readState(operation: *Operation, tx: *db.Transaction, arena: Allocator) db.DatabaseError!?[]const u8 {
        var state: statements.StateReader = .{ .allocator = arena };
        _ = tx.execute(statements.selectState(tx.writer.client.dialect), &wire.idBindings(operation.id), state.sink()) catch |err| {
            return if (state.corrupt) operation.corrupt(error.DecodeFailed) else err;
        };
        return state.value;
    }

    fn revise(operation: *Operation, tx: *db.Transaction, arena: Allocator, status: FenceStatus) db.DatabaseError!void {
        const current = try operation.readState(tx, arena);
        const owned = status == .owned;
        const progress = if (current) |state| operation.store.inProgress(state) else false;
        switch (operation.change) {
            .heartbeat => |request| {
                if (current != null and owned and progress) {
                    try statements.heartbeat(tx, operation.id, request.time, request.checkpoint);
                }
                operation.result = .{ .heartbeat = if (current == null) .not_found else if (!owned) .fence_lost else if (!progress) .state_changed else .updated };
            },
            .finish => |request| {
                if (current != null and owned and progress) {
                    try statements.finish(tx, operation.id, request.state, request.time, request.fields);
                }
                operation.result = .{ .finish = if (current == null) .not_found else if (!owned) .fence_lost else if (!progress) .state_changed else .finished };
            },
            .patch => |fields| {
                if (current != null and owned) try statements.patch(tx, operation.id, fields);
                operation.result = .{ .patch = if (current == null) .not_found else if (!owned) .fence_lost else .patched };
            },
            .put => return error.InvalidStatement,
        }
    }
};

test {
    _ = testing;
}
