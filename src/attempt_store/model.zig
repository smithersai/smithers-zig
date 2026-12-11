const std = @import("std");
const run_store = @import("../run_store.zig");
const database = @import("../database.zig");

pub const max_identifier_length = 1024;
pub const maximum_checkpoint_bytes = 16 * 1024 * 1024;
pub const maximum_value_bytes = 32 * 1024 * 1024;
pub const maximum_list_run_page = 256;
pub const maximum_json_depth = 128;
pub const maximum_json_nodes = 100_000;
pub const max_safe_integer = (1 << 53) - 1;

pub const OwnerId = run_store.OwnerId;
pub const JsonValue = std.json.Value;

pub const AttemptStoreError = std.mem.Allocator.Error || std.Io.Cancelable || error{
    InvalidAttempt,
    Constraint,
    DecodeFailed,
    PersistenceFailed,
    Unknown,
};

pub const AttemptStoreErrorCode = enum {
    invalid_attempt,
    constraint,
    decode_failed,
    persistence_failed,
    unknown,

    pub const tag = "@smthrs/run-store/AttemptStoreError";

    pub fn fromError(err: AttemptStoreError) ?AttemptStoreErrorCode {
        return switch (err) {
            error.InvalidAttempt => .invalid_attempt,
            error.Constraint => .constraint,
            error.DecodeFailed => .decode_failed,
            error.PersistenceFailed => .persistence_failed,
            error.Unknown => .unknown,
            error.OutOfMemory, error.Canceled => null,
        };
    }
};

pub const AttemptId = struct {
    run_id: []const u8,
    step_key_digest: []const u8,
    attempt: u64,

    pub fn validate(id: AttemptId) AttemptStoreError!void {
        if (!validIdentifier(id.run_id) or !validIdentifier(id.step_key_digest)) return error.InvalidAttempt;
        try validateBound(id.attempt);
    }
};

pub const Attempt = struct {
    id: AttemptId,
    state: []const u8,
    started_at_ms: u64,
    finished_at_ms: ?u64 = null,
    heartbeat_at_ms: ?u64 = null,
    checkpoint: ?JsonValue = null,
    @"error": ?JsonValue = null,
    outcome: ?JsonValue = null,
    meta: JsonValue,
};

pub const FinishAttempt = struct {
    id: AttemptId,
    state: []const u8,
    finished_at_ms: u64,
    @"error": ?JsonValue = null,
    outcome: ?JsonValue = null,
    meta: ?JsonValue = null,
};

pub const AttemptPatch = struct {
    checkpoint: ?JsonValue = null,
    @"error": ?JsonValue = null,
    outcome: ?JsonValue = null,
    meta: ?JsonValue = null,
};

pub const PutResult = enum { inserted, upserted, existing_same, conflict, fence_lost, run_not_found };
pub const HeartbeatResult = enum { updated, fence_lost, not_found, state_changed };
pub const FinishResult = enum { finished, fence_lost, not_found, state_changed };
pub const PatchResult = enum { patched, not_found, fence_lost };

pub const Options = struct {
    in_progress_states: []const []const u8 = &.{"running"},
    max_checkpoint_bytes: usize = 1024 * 1024,
    put_mode: enum { insert, upsert } = .insert,
};

pub const Cursor = struct { step_key_digest: []const u8, attempt: i64 };
pub const ListRunPage = struct { limit: usize = maximum_list_run_page, after: ?Cursor = null };

pub const OwnedAttempt = struct {
    arena: *std.heap.ArenaAllocator,
    value: Attempt,

    pub fn deinit(result: *OwnedAttempt) void {
        destroyArena(result.arena);
        result.* = undefined;
    }
};

pub const AttemptPage = struct {
    arena: *std.heap.ArenaAllocator,
    rows: []const Attempt,

    pub fn deinit(page: *AttemptPage) void {
        destroyArena(page.arena);
        page.* = undefined;
    }
};

pub const FenceStatus = enum { owned, lost, run_not_found, corrupt };

/// Consults or locks the host's run-owner row using this exact write transaction.
pub const RunFence = struct {
    context: ?*const anyopaque,
    check_fn: *const fn (?*const anyopaque, *database.Transaction, []const u8, OwnerId) database.DatabaseError!FenceStatus,
};

pub fn validIdentifier(identifier: []const u8) bool {
    if (identifier.len == 0 or identifier.len > max_identifier_length * 3) return false;
    const view = std.unicode.Utf8View.init(identifier) catch return false;
    var iterator = view.iterator();
    var length: usize = 0;
    while (iterator.nextCodepoint()) |cp| {
        if (cp == 0) return false;
        length += if (cp <= 0xffff) @as(usize, 1) else 2;
        if (length > max_identifier_length) return false;
    }
    return true;
}

pub fn validateBound(value: u64) AttemptStoreError!void {
    if (value > max_safe_integer) return error.InvalidAttempt;
}

pub fn validateOwner(owner: OwnerId) AttemptStoreError!void {
    if (!validIdentifier(owner.host_id) or !validIdentifier(owner.nonce)) return error.InvalidAttempt;
    try validateBound(owner.pid);
}

pub fn createArena(allocator: std.mem.Allocator) std.mem.Allocator.Error!*std.heap.ArenaAllocator {
    const arena = try allocator.create(std.heap.ArenaAllocator);
    arena.* = .init(allocator);
    return arena;
}

pub fn destroyArena(arena: *std.heap.ArenaAllocator) void {
    const allocator = arena.child_allocator;
    arena.deinit();
    allocator.destroy(arena);
}

pub fn fromDatabase(err: database.DatabaseError) AttemptStoreError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        error.Constraint => error.Constraint,
        else => error.PersistenceFailed,
    };
}
