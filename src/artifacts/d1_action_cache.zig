//! The hosted result-only action cache over a pinned, scoped D1 binding.
const std = @import("std");
const db = @import("../database.zig");
const canonical = @import("../canonical.zig");
const admission = @import("../build_infra/admission.zig");
const publication = @import("../build_infra/publication.zig");
const contract = @import("store.zig");
const action = @import("action_cache.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Runtime = contract.Runtime;
const ActionError = contract.ArtifactStoreError;

pub const Error = Allocator.Error || Io.Cancelable || error{
    D1DependencyFailed,
    D1PublicationLost,
    D1ResultInvalid,
    D1ResultNonCanonical,
    D1RowInvalid,
    InvalidConfiguration,
    InvalidScope,
    InvalidEntry,
    InvalidFence,
    TransportFailed,
};
pub const migrations = @import("d1/schema.zig").migrations;
pub const max_publication_attempts = 3;
pub const read_touch_days = 1;
const dependency_ms = 30_000;

const stale_cutoff = std.fmt.comptimePrint("strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '-{d} days')", .{read_touch_days});
const touched =
    \\UPDATE smithers_build_cache_entry
    \\SET last_accessed_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now'),
    \\access_count = CASE WHEN access_count < 9223372036854775807 THEN access_count + 1 ELSE access_count END
    \\WHERE key_digest = ?
;
const insert =
    \\INSERT INTO smithers_build_cache_entry
    \\(key_digest, entry_json, result_json, created_at_ms, recorded_run_id, recorded_event_seq)
    \\VALUES (?, ?, ?, ?, NULL, NULL)
    \\ON CONFLICT (key_digest) DO NOTHING RETURNING key_digest
;
const select_entry = "SELECT CASE WHEN length(CAST(entry_json AS BLOB)) <= ? THEN entry_json END AS entry_json, " ++
    "last_accessed_at < " ++ stale_cutoff ++ " AS stale FROM smithers_build_cache_entry WHERE key_digest = ?";
const touch_stale = touched ++ " AND last_accessed_at < " ++ stale_cutoff ++ " RETURNING key_digest";
const touch_result = touched ++ " RETURNING CASE WHEN length(CAST(result_json AS BLOB)) <= ? THEN result_json END AS result_json";
const delete_key = "DELETE FROM smithers_build_cache_entry WHERE key_digest = ? RETURNING key_digest";
const delete_fenced = "DELETE FROM smithers_build_cache_entry WHERE key_digest = ? AND recorded_run_id = ? AND recorded_event_seq = ? RETURNING key_digest";

/// A binding owns one deployed D1 database. Each invocation executes the
/// prepared statement with typed values and borrows its rows for the sink.
/// It must honor cancellation and the absolute deadline.
pub const Binding = struct {
    context: ?*anyopaque,
    execute: *const fn (?*anyopaque, Allocator, Io, Io.Timeout, []const u8, []const db.Value, db.RowSink) db.DatabaseError!void,
};

/// Native composition for a dedicated autocommit SQLite handle. The owner
/// pins the same database to this store's namespace across connections and
/// opens the handle with immediate busy reporting.
pub const SqliteBinding = struct {
    client: db.SqlClient,
    gate: Io.Mutex = .init,

    pub fn init(client: db.SqlClient) Error!SqliteBinding {
        if (client.dialect != .sqlite or client.read_only) return error.InvalidConfiguration;
        return .{ .client = client };
    }

    pub fn service(binding: *SqliteBinding) Binding {
        return .{ .context = binding, .execute = execute };
    }

    fn execute(context: ?*anyopaque, allocator: Allocator, io: Io, timeout: Io.Timeout, sql: []const u8, args: []const db.Value, sink: db.RowSink) db.DatabaseError!void {
        const binding: *SqliteBinding = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        const deadline = timeout.toDeadline(io);
        const interval = Io.Duration.fromMilliseconds(1);
        while (!binding.gate.tryLock()) {
            const remaining = if (deadline.toDurationFromNow(io)) |duration| duration.raw else interval;
            if (remaining.nanoseconds <= 0) return error.DatabaseIo;
            try io.sleep(.fromNanoseconds(@min(remaining.nanoseconds, interval.nanoseconds)), .awake);
        }
        defer binding.gate.unlock(io);
        if (deadline.toDurationFromNow(io)) |remaining| {
            if (remaining.raw.nanoseconds <= 0) return error.DatabaseIo;
        }
        _ = try binding.client.execute(allocator, io, sql, args, sink);
    }
};

pub const Store = struct {
    namespace: []const u8,
    allocator: Allocator,
    binding: Binding,

    /// The namespace and binding borrow the owning host's lifetime.
    pub fn init(namespace: []const u8, allocator: Allocator, binding: Binding) Error!Store {
        if (!admission.validKey(namespace)) return error.InvalidConfiguration;
        return .{ .namespace = namespace, .allocator = allocator, .binding = binding };
    }

    pub fn service(store: *Store) action.Store {
        return .{ .context = store, .get = getPort, .put = putPort, .delete = deletePort };
    }

    pub fn get(store: Store, parent: Runtime, allocator: Allocator, key: action.Key, maximum: usize) Error!?[]u8 {
        try store.requireScope(key);
        const runtime = parent.bounded(dependency_ms);
        const limit = @min(maximum, publication.max_action_body_bytes);
        var row: BodyRow = .{ .allocator = allocator, .maximum = limit };
        errdefer if (row.body) |bytes| allocator.free(bytes);
        try store.query(runtime, allocator, select_entry, &.{ .{ .integer = @intCast(limit) }, .{ .text = key.text } }, row.sink());
        if (row.rejected) return error.D1RowInvalid;
        if (row.stale) _ = try store.keyQuery(runtime, allocator, key.text, touch_stale, &.{.{ .text = key.text }});
        return row.body;
    }

    /// The HTTP publication parser supplies the checked body and discriminator.
    pub fn put(store: Store, parent: Runtime, allocator: Allocator, key: action.Key, entry: action.Entry) Error!action.Result {
        try store.requireScope(key);
        const runtime = parent.bounded(dependency_ms);
        if (entry.body.len > publication.max_action_body_bytes or entry.result_json.len > publication.max_canonical_bytes or
            (entry.created_at_ms orelse 0) > admission.safe_integer or
            key.text.len + entry.body.len + entry.result_json.len > publication.max_row_bytes)
            return error.InvalidEntry;
        const created: db.Value = if (entry.created_at_ms) |ms| .{ .integer = @intCast(ms) } else .null;
        for (0..max_publication_attempts) |_| {
            if (try store.keyQuery(runtime, allocator, key.text, insert, &.{
                .{ .text = key.text }, .{ .text = entry.body }, .{ .text = entry.result_json }, created,
            })) return .inserted;
            var row: ResultRow = .{ .allocator = allocator };
            defer if (row.result) |text| allocator.free(text);
            try store.query(runtime, allocator, touch_result, &.{
                .{ .text = key.text }, .{ .integer = publication.max_canonical_bytes },
            }, row.sink());
            if (row.rejected) return error.D1ResultInvalid;
            if (row.result) |text| {
                try validateStoredResult(allocator, text);
                return if (std.mem.eql(u8, text, entry.result_json)) .identical else .conflict;
            }
        }
        return error.D1PublicationLost;
    }

    pub fn delete(store: Store, parent: Runtime, key: action.Key, fence: ?action.Fence) Error!bool {
        try store.requireScope(key);
        const runtime = parent.bounded(dependency_ms);
        const protection = fence orelse return store.keyQuery(runtime, store.allocator, key.text, delete_key, &.{.{ .text = key.text }});
        if (!admission.validRunId(protection.run_id) or protection.event_seq > admission.safe_integer)
            return error.InvalidFence;
        return store.keyQuery(runtime, store.allocator, key.text, delete_fenced, &.{
            .{ .text = key.text }, .{ .text = protection.run_id }, .{ .integer = @intCast(protection.event_seq) },
        });
    }

    fn requireScope(store: Store, key: action.Key) Error!void {
        if (!std.mem.eql(u8, store.namespace, key.namespace)) return error.InvalidScope;
        if (!admission.validKey(key.text)) return error.InvalidEntry;
    }

    fn query(store: Store, runtime: Runtime, allocator: Allocator, sql: []const u8, args: []const db.Value, sink: db.RowSink) Error!void {
        try ready(runtime);
        store.binding.execute(store.binding.context, allocator, runtime.io, runtime.timeout, sql, args, sink) catch |err| switch (err) {
            error.Canceled, error.OutOfMemory => |host| return host,
            else => return error.D1DependencyFailed,
        };
        try ready(runtime);
    }

    fn keyQuery(store: Store, runtime: Runtime, allocator: Allocator, key: []const u8, sql: []const u8, args: []const db.Value) Error!bool {
        var row: KeyRow = .{ .expected = key };
        try store.query(runtime, allocator, sql, args, row.sink());
        if (row.rejected) return error.D1RowInvalid;
        return row.found;
    }

    fn getPort(context: ?*anyopaque, runtime: Runtime, allocator: Allocator, key: action.Key, maximum: usize) ActionError!?[]u8 {
        const store: *Store = @ptrCast(@alignCast(context orelse return error.InvalidConfiguration));
        return store.get(runtime, allocator, key, maximum) catch |err| return actionError(runtime, err);
    }

    fn putPort(context: ?*anyopaque, runtime: Runtime, allocator: Allocator, key: action.Key, entry: action.Entry) ActionError!action.Result {
        const store: *Store = @ptrCast(@alignCast(context orelse return error.InvalidConfiguration));
        return store.put(runtime, allocator, key, entry) catch |err| return actionError(runtime, err);
    }

    fn deletePort(context: ?*anyopaque, runtime: Runtime, key: action.Key, fence: ?action.Fence) ActionError!bool {
        const store: *Store = @ptrCast(@alignCast(context orelse return error.InvalidConfiguration));
        return store.delete(runtime, key, fence) catch |err| return actionError(runtime, err);
    }
};

fn ready(runtime: Runtime) Error!void {
    try runtime.io.checkCancel();
    if (runtime.timeout.toDurationFromNow(runtime.io)) |remaining| {
        if (remaining.raw.nanoseconds <= 0) return error.TransportFailed;
    }
}

fn actionError(runtime: Runtime, err: Error) ActionError {
    return switch (err) {
        error.Canceled, error.OutOfMemory, error.InvalidConfiguration, error.TransportFailed => |failure| failure,
        else => {
            runtime.report(.storage_failed, err);
            return error.Unavailable;
        },
    };
}

fn fieldNamed(fields: []const db.Field, name: []const u8) ?db.Value {
    for (fields) |field| {
        if (std.mem.eql(u8, field.name, name)) return field.value;
    }
    return null;
}

const KeyRow = struct {
    expected: []const u8,
    found: bool = false,
    rejected: bool = false,

    fn sink(state: *KeyRow) db.RowSink {
        return .{ .context = state, .row = row };
    }

    fn row(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const state: *KeyRow = @ptrCast(@alignCast(context.?));
        const value = fieldNamed(fields, "key_digest") orelse .null;
        if (state.found or fields.len != 1 or value != .text or !std.mem.eql(u8, value.text, state.expected)) {
            state.rejected = true;
            return;
        }
        state.found = true;
    }
};

const BodyRow = struct {
    allocator: Allocator,
    maximum: usize,
    body: ?[]u8 = null,
    stale: bool = false,
    rejected: bool = false,

    fn sink(state: *BodyRow) db.RowSink {
        return .{ .context = state, .row = row };
    }

    fn row(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const state: *BodyRow = @ptrCast(@alignCast(context.?));
        const value = fieldNamed(fields, "entry_json") orelse .null;
        const stale = fieldNamed(fields, "stale") orelse .null;
        if (state.body != null or fields.len != 2 or value != .text or value.text.len > state.maximum or
            stale != .integer or (stale.integer != 0 and stale.integer != 1))
        {
            state.rejected = true;
            return;
        }
        state.body = try state.allocator.dupe(u8, value.text);
        state.stale = stale.integer == 1;
    }
};

const ResultRow = struct {
    allocator: Allocator,
    result: ?[]u8 = null,
    rejected: bool = false,

    fn sink(state: *ResultRow) db.RowSink {
        return .{ .context = state, .row = row };
    }

    fn row(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const state: *ResultRow = @ptrCast(@alignCast(context.?));
        const value = fieldNamed(fields, "result_json") orelse .null;
        if (state.result != null or fields.len != 1 or value != .text or value.text.len > publication.max_canonical_bytes) {
            state.rejected = true;
            return;
        }
        state.result = try state.allocator.dupe(u8, value.text);
    }
};

fn validateStoredResult(allocator: Allocator, text: []const u8) Error!void {
    const parsed = canonical.parseLegacyDocument(allocator, text, .{
        .max_bytes = publication.max_canonical_bytes,
        .preserve_number_lexemes = true,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.D1ResultInvalid,
    };
    defer parsed.deinit();
    var members: usize = 0;
    try validateResultShape(parsed.value, 0, &members);
    var owned: Io.Writer.Allocating = .init(allocator);
    defer owned.deinit();
    canonical.writeWith(allocator, &owned.writer, parsed.value, .{ .lone_surrogates = .escape }) catch |err| switch (err) {
        error.OutOfMemory, error.WriteFailed => return error.OutOfMemory,
        else => return error.D1ResultInvalid,
    };
    const rendered = owned.written();
    if (rendered.len > publication.max_canonical_bytes) return error.D1ResultInvalid;
    if (!std.mem.eql(u8, rendered, text)) return error.D1ResultNonCanonical;
}

fn validateResultShape(value: std.json.Value, depth: usize, members: *usize) Error!void {
    if (depth > publication.max_json_depth) return error.D1ResultInvalid;
    const children = switch (value) {
        .array => |array| array.items,
        .object => |object| object.values(),
        .number_string => |lexeme| {
            const number = std.fmt.parseFloat(f64, lexeme) catch return error.D1ResultInvalid;
            if (!std.math.isFinite(number) or (number == 0 and std.math.signbit(number))) return error.D1ResultInvalid;
            return;
        },
        else => return,
    };
    if (children.len > publication.max_members - members.*) return error.D1ResultInvalid;
    members.* += children.len;
    for (children) |child| try validateResultShape(child, depth + 1, members);
}
