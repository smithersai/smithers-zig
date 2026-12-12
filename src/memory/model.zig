//! Public note models and stable memory failures.
const std = @import("std");
const db = @import("../database.zig");
const scope = @import("namespace.zig");

pub const Error = std.mem.Allocator.Error || std.Io.Cancelable || error{
    NotFound,
    FtsNotEnabled,
    InvalidNamespace,
    InvalidTag,
    InvalidArgument,
    SupersedeConflict,
    IdempotencyConflict,
    CompactionConflict,
    EmbeddingUnavailable,
    VectorModelMismatch,
    Store,
};

pub const ErrorCode = enum {
    not_found,
    fts_not_enabled,
    invalid_namespace,
    invalid_tag,
    invalid_argument,
    supersede_conflict,
    idempotency_conflict,
    compaction_conflict,
    embedding_unavailable,
    vector_model_mismatch,
    store,
};

pub const MemoryError = struct {
    pub const tag = "flows/memory/MemoryError";

    code: ErrorCode,
    message: []const u8,
    path: ?[]const []const u8 = null,

    pub fn fromError(err: Error) ?MemoryError {
        return switch (err) {
            error.NotFound => .{ .code = .not_found, .message = "Memory note was not found" },
            error.FtsNotEnabled => .{ .code = .fts_not_enabled, .message = "Memory text search is not enabled" },
            error.InvalidNamespace => .{
                .code = .invalid_namespace,
                .message = "Memory namespace is invalid or denied",
            },
            error.InvalidTag => .{
                .code = .invalid_tag,
                .message = "Memory tags violate the vocabulary or 16-tag cap",
            },
            error.InvalidArgument => .{ .code = .invalid_argument, .message = "Invalid memory operation argument" },
            error.SupersedeConflict => .{
                .code = .supersede_conflict,
                .message = "Memory note supersession conflicts",
            },
            error.IdempotencyConflict => .{
                .code = .idempotency_conflict,
                .message = "Memory lifecycle binding conflicts",
            },
            error.CompactionConflict => .{ .code = .compaction_conflict, .message = "Memory compaction conflicts" },
            error.EmbeddingUnavailable => .{
                .code = .embedding_unavailable,
                .message = "Memory embedding is unavailable",
            },
            error.VectorModelMismatch => .{ .code = .vector_model_mismatch, .message = "Memory vector models differ" },
            error.Store => .{ .code = .store, .message = "Memory storage operation failed" },
            error.Canceled, error.OutOfMemory => null,
        };
    }

    pub fn jsonStringify(err: MemoryError, stream: *std.json.Stringify) std.Io.Writer.Error!void {
        try stream.beginObject();
        try stream.objectField("_tag");
        try stream.write(tag);
        try stream.objectField("code");
        try stream.write(err.code);
        try stream.objectField("message");
        try stream.write(err.message);
        if (err.path) |path| {
            try stream.objectField("path");
            try stream.write(path);
        }
        try stream.endObject();
    }
};

pub const max_safe_integer = (1 << 53) - 1;
pub const NoteStatus = enum { pending, accepted, rejected };

pub const Clock = struct {
    context: ?*const anyopaque,
    now_ms: *const fn (?*const anyopaque, std.Io) std.Io.Cancelable!i64,

    pub fn sample(clock: Clock, io: std.Io) Error!i64 {
        const ms = try clock.now_ms(clock.context, io);
        if (!validTime(ms)) return error.Store;
        return ms;
    }
};

pub const Administration = struct {
    context: ?*anyopaque,
    check: *const fn (?*anyopaque, std.Io, Operation) (std.mem.Allocator.Error || std.Io.Cancelable || error{AuthorityUnavailable})!bool,

    pub const Operation = enum { list_all, expire, list_threads, list_thread_refs };

    pub fn require(admin: ?Administration, io: std.Io, operation: Operation) Error!void {
        const service = admin orelse return error.InvalidNamespace;
        const allowed = service.check(service.context, io, operation) catch |err| switch (err) {
            error.AuthorityUnavailable => return error.Store,
            else => |refusal| return refusal,
        };
        if (!allowed) return error.InvalidNamespace;
    }
};

pub fn admitNamespace(authority: scope.Authority, allocator: std.mem.Allocator, io: std.Io, input: scope.Input, access: scope.Access) Error!scope.Namespace {
    const namespace = try scope.resolveIdentity(input);
    authority.require(allocator, io, namespace, access) catch |err| switch (err) {
        error.AuthorityUnavailable => return error.Store,
        else => |refusal| return refusal,
    };
    return namespace;
}

pub const Note = struct {
    namespace: scope.Namespace,
    id: []const u8,
    text: []const u8,
    tags: []const []const u8,
    provenance: std.json.Value,
    status: NoteStatus,
    created_at_ms: i64,
    status_at_ms: ?i64 = null,
    accepted_todo: ?[]const u8 = null,
};

pub const PutNoteInput = struct {
    namespace: scope.Input,
    id: []const u8,
    text: []const u8,
    tags: []const []const u8,
    provenance: std.json.Value = .{ .object = .empty },
    status: NoteStatus = .accepted,
    supersedes: []const []const u8 = &.{},
};

pub const GetNoteInput = struct { namespace: scope.Input, id: []const u8 };
pub const SetNoteStatusInput = struct {
    namespace: scope.Input,
    id: []const u8,
    status: NoteStatus,
    accepted_todo: ?[]const u8 = null,
};

pub const SupersedeInput = struct {
    namespace: scope.Input,
    superseder_id: []const u8,
    target_id: []const u8,
};

pub const StatusFilter = union(enum) { any, one: NoteStatus, only: []const NoteStatus };
pub const ListNotesInput = struct {
    namespace: scope.Input,
    prefix: ?[]const u8 = null,
    ids: ?[]const []const u8 = null,
    limit: ?usize = null,
    tag_groups: []const scope.TagGroup = &.{},
    status: StatusFilter = .{ .one = .accepted },
    include_superseded: bool = false,
};

pub const OwnedNote = Owned(Note);
pub const OwnedNotes = Owned([]const Note);

pub fn Owned(comptime T: type) type {
    return struct {
        arena: *std.heap.ArenaAllocator,
        value: T,

        pub fn deinit(owned: *@This()) void {
            release(owned.arena);
            owned.* = undefined;
        }
    };
}

pub fn newArena(allocator: std.mem.Allocator) std.mem.Allocator.Error!*std.heap.ArenaAllocator {
    const arena = try allocator.create(std.heap.ArenaAllocator);
    arena.* = .init(allocator);
    return arena;
}

pub fn release(arena: *std.heap.ArenaAllocator) void {
    const allocator = arena.child_allocator;
    arena.deinit();
    allocator.destroy(arena);
}

pub fn fromDatabase(err: db.DatabaseError) Error {
    return switch (err) {
        error.Canceled => error.Canceled,
        error.OutOfMemory => error.OutOfMemory,
        else => error.Store,
    };
}

pub fn validTime(ms: i64) bool {
    return ms >= 0 and ms <= max_safe_integer;
}

pub fn requireId(id: []const u8) error{InvalidArgument}!void {
    if (id.len == 0 or !scope.validText(id)) return error.InvalidArgument;
}
