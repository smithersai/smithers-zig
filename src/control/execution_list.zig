//! Exact execution observations within an authorized Control run tree.
const std = @import("std");
const json = @import("../rpc/json.zig");
const crypto = @import("../crypto.zig");
const journal = @import("../journal.zig");
const runs = @import("../run_store.zig");
const protocol = @import("protocol.zig");
const read = @import("read.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const max_batch = 200;
const max_ancestry = 128;
const max_request_bytes = 256 * 1024;

pub const Error = Allocator.Error || Io.Cancelable || error{ExecutionSnapshotFailed};

pub const Position = struct {
    source: [32]u8,
    revision: u64,

    pub fn valid(position: Position) bool {
        if (position.revision > protocol.max_safe_integer) return false;
        for (position.source) |byte| {
            if (!std.ascii.isDigit(byte) and !(byte >= 'a' and byte <= 'f')) return false;
        }
        return true;
    }
};

pub const Waiting = struct {
    reason: []const u8,
    wake_at: ?u64 = null,
    token_digest: ?[64]u8 = null,
    request: ?json.Json = null,
};

pub const Observation = struct {
    flow: []const u8,
    status: runs.RunStatus,
    created_at: u64,
    started_at: ?u64 = null,
    finished_at: ?u64 = null,
    parent: ?[]const u8 = null,
    lineage: []const u8,
    ordinal: u64 = 0,
    cancel_at: ?u64 = null,
    waiting: ?Waiting = null,

    fn valid(observation: Observation, id: []const u8) bool {
        if (observation.flow.len == 0 or !std.unicode.utf8ValidateSlice(observation.flow) or !validId(observation.lineage)) return false;
        if (observation.parent) |parent| {
            if (!validId(parent) or std.mem.eql(u8, id, parent)) return false;
        }
        if (observation.waiting) |waiting| {
            if (waiting.reason.len == 0 or !std.unicode.utf8ValidateSlice(waiting.reason)) return false;
            if (waiting.token_digest) |digest| _ = crypto.parseDigest(&digest) catch return false;
            if (!safe(waiting.wake_at)) return false;
        }
        return safe(observation.created_at) and safe(observation.started_at) and safe(observation.finished_at) and
            safe(observation.ordinal) and safe(observation.cancel_at);
    }
};

pub const Row = struct {
    id: []const u8,
    revision: u64,
    data: union(enum) { observed: Observation, missing: bool },

    fn valid(row: Row, id: []const u8, at: Position) bool {
        if (row.revision > at.revision or !std.mem.eql(u8, id, row.id)) return false;
        return switch (row.data) {
            .observed => |value| row.revision != 0 and value.valid(id),
            .missing => |deleted| if (deleted) row.revision != 0 else row.revision == at.revision,
        };
    }
};

pub const Request = struct {
    root: []const u8,
    ids: []const []const u8,

    fn decode(arena: Allocator, fields: json.Object) (Allocator.Error || error{InvalidPayload})!Request {
        const root = try json.field(fields, "runId");
        if (!validId(root)) return error.InvalidPayload;
        const raw = try json.require(fields, "executionIds");
        if (raw != .array or raw.array.items.len > max_batch) return error.InvalidPayload;
        const ids = try arena.alloc([]const u8, raw.array.items.len);
        errdefer arena.free(ids);
        for (raw.array.items, ids) |item, *id| {
            id.* = try json.string(item);
            if (!validId(id.*)) return error.InvalidPayload;
        }
        return .{ .root = root, .ids = ids };
    }
};

/// Owns evidence for one transaction's source and revision. Rows borrow the
/// supplied arena and must not include unredacted wake addresses.
pub const Snapshot = struct {
    context: *const anyopaque,
    position: Position,
    find: *const fn (*const anyopaque, Allocator, Io, []const u8) Error!Row,
};

/// Runs the projection inside the owning engine database's read transaction.
pub const Source = struct {
    context: *const anyopaque,
    read: *const fn (*const anyopaque, Allocator, Io, Request) Error!json.Json,
};

pub fn list(arena: Allocator, io: Io, access: protocol.Access, service: read.ReadService, source: ?Source, fields: json.Object) !protocol.DomainPage {
    const request = try Request.decode(arena, fields);
    defer arena.free(request.ids);
    if (!access.sees_all_runs) {
        if (std.mem.startsWith(u8, request.root, "plan:")) return missing(request.root);
        const actor = access.principal.actor;
        const launcher: protocol.Launcher = .{ .id = actor.id, .kind = actor.kind };
        const catalog = service.catalog;
        const known = (catalog.find(catalog.context, arena, io, request.root, launcher) catch |err| switch (err) {
            error.PersistenceFailed => return failure(),
            else => |host| return host,
        }) orelse return missing(request.root);
        if (!std.mem.eql(u8, request.root, known.key.runId) or !launcher.admits(known.launched_by))
            return missing(request.root);
    }
    var root = service.store.get(request.root) catch |err| switch (err) {
        error.NotFoundRow => return missing(request.root),
        error.Canceled, error.OutOfMemory => |host| return host,
        else => return failure(),
    };
    root.deinit();
    const reader = source orelse return .{ .page = try unsupported(arena, request.ids) };
    const response = reader.read(reader.context, arena, io, request) catch |err| switch (err) {
        error.ExecutionSnapshotFailed => return failure(),
        else => |host| return host,
    };
    return .{ .page = response };
}

fn unsupported(arena: Allocator, ids: []const []const u8) !json.Json {
    const items = try arena.alloc(json.Json, ids.len);
    defer arena.free(items);
    for (ids, items) |id, *item| item.* = try unavailable(arena, id, "unsupported");
    return protocol.objectFrom(arena, .{
        ._tag = "executions",
        .source = @as(json.Json, .null),
        .revision = @as(json.Json, .null),
        .items = items,
    });
}

/// Produces an owned wire response using rows from a single pinned snapshot.
pub fn project(arena: Allocator, io: Io, snapshot: Snapshot, redactor: journal.Redactor, request: Request) Error!json.Json {
    if (!snapshot.position.valid() or request.ids.len > max_batch or !validId(request.root)) return error.ExecutionSnapshotFailed;
    var cache: Cache = .{ .snapshot = snapshot, .arena = arena, .io = io };
    defer cache.rows.deinit(arena);
    const items = try arena.alloc(json.Json, request.ids.len);
    defer arena.free(items);
    for (request.ids, items) |id, *item| {
        if (!validId(id)) return error.ExecutionSnapshotFailed;
        const row = try cache.find(id);
        const scope = try cache.belongs(request.root, row);
        item.* = switch (scope) {
            .inside => try encodeRow(arena, row, snapshot.position.source, redactor),
            .outside => try unavailable(arena, id, "outside-run"),
            .uncertain => try unavailable(arena, id, "ancestry-unavailable"),
        };
    }
    return object(arena, .{
        ._tag = "executions",
        .source = &snapshot.position.source,
        .revision = snapshot.position.revision,
        .items = items,
    });
}

const Reach = enum { inside, outside, uncertain };

const Cache = struct {
    arena: Allocator,
    io: Io,
    snapshot: Snapshot,
    rows: std.StringHashMapUnmanaged(Row) = .empty,

    fn find(cache: *Cache, id: []const u8) Error!Row {
        try cache.io.checkCancel();
        if (cache.rows.get(id)) |row| return row;
        const snapshot = cache.snapshot;
        const row = try snapshot.find(snapshot.context, cache.arena, cache.io, id);
        if (!row.valid(id, snapshot.position)) return error.ExecutionSnapshotFailed;
        try cache.rows.put(cache.arena, row.id, row);
        return row;
    }

    fn belongs(cache: *Cache, root: []const u8, start: Row) Error!Reach {
        var current = start;
        var seen: [max_ancestry][]const u8 = undefined;
        for (0..max_ancestry) |depth| {
            if (std.mem.eql(u8, current.id, root))
                return if (current.data == .observed or depth == 0) .inside else .uncertain;
            if (current.data != .observed) return .uncertain;
            for (seen[0..depth]) |prior| if (std.mem.eql(u8, prior, current.id)) return .uncertain;
            seen[depth] = current.id;
            const row = current.data.observed;
            if (row.parent) |parent| {
                current = try cache.find(parent);
                continue;
            }
            if (row.ordinal == 0 or !std.mem.eql(u8, row.lineage, root)) return .outside;
            const original = (try cache.find(root)).data;
            if (original != .observed or !std.mem.eql(u8, original.observed.lineage, root)) return .uncertain;
            return .inside;
        }
        return .uncertain;
    }
};

fn encodeRow(arena: Allocator, row: Row, source: [32]u8, redactor: journal.Redactor) Error!json.Json {
    const observed = switch (row.data) {
        .observed => |observed| observed,
        .missing => |deleted| return object(arena, .{
            ._tag = "Missing",
            .executionId = row.id,
            .source = &source,
            .revision = row.revision,
            .deleted = deleted,
        }),
    };
    const waiting: json.Json = if (observed.waiting) |wait| waiting: {
        const request = if (wait.request) |value|
            redactor.apply(arena, value, max_request_bytes) catch |err| switch (err) {
                error.OutOfMemory, error.Canceled => |host| return host,
                else => return error.ExecutionSnapshotFailed,
            }
        else
            null;
        break :waiting try object(arena, .{
            .reason = wait.reason,
            .wakeAtMs = integer(wait.wake_at),
            .tokenDigest = if (wait.token_digest) |digest| text(&digest) else .null,
            .request = request,
        });
    } else .null;
    return object(arena, .{
        ._tag = "Observed",
        .executionId = row.id,
        .source = &source,
        .revision = row.revision,
        .observation = .{
            .executionId = row.id,
            .flowName = observed.flow,
            .status = observed.status,
            .createdAtMs = observed.created_at,
            .startedAtMs = integer(observed.started_at),
            .finishedAtMs = integer(observed.finished_at),
            .parentRunId = text(observed.parent),
            .lineageId = observed.lineage,
            .roundOrdinal = observed.ordinal,
            .cancelRequestedAtMs = integer(observed.cancel_at),
            .waiting = waiting,
        },
    });
}

fn text(value: ?[]const u8) json.Json {
    return if (value) |string| .{ .string = string } else .null;
}

fn integer(value: ?u64) json.Json {
    return if (value) |number| .{ .integer = @intCast(number) } else .null;
}

fn safe(value: ?u64) bool {
    return (value orelse 0) <= protocol.max_safe_integer;
}

fn object(arena: Allocator, model: anytype) Error!json.Json {
    return protocol.objectFrom(arena, model) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.ExecutionSnapshotFailed,
    };
}

fn unavailable(arena: Allocator, id: []const u8, reason: []const u8) Error!json.Json {
    return object(arena, .{ ._tag = "Unavailable", .executionId = id, .reason = reason });
}

pub fn validId(value: []const u8) bool {
    const length = json.utf16Length(value) orelse return false;
    return length > 0 and length <= 1024 and std.mem.indexOfScalar(u8, value, 0) == null;
}

fn missing(id: []const u8) protocol.DomainPage {
    return .{ .fail = .{ .RunNotFound = id } };
}

fn failure() protocol.DomainPage {
    return .{ .fail = .{ .PersistenceError = "NativeExecutionRead" } };
}
