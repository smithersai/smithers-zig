//! Owned durable wait rows and native projections of the Effect Exit wire.
const std = @import("std");
const deferred = @import("../durable_deferred.zig");
const canonical = @import("../canonical.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;

pub const DeferredAddress = deferred.Address;

pub const ClockAddress = struct {
    flow_name: []const u8,
    execution_id: []const u8,
    clock_name: []const u8,
};

pub const DeferredRow = struct {
    address: DeferredAddress,
    exit_json: []const u8,
    metadata_json: ?[]const u8 = null,
    completed_at_ms: i64,
    consumed_at_ms: ?i64 = null,

    /// Produces a typed view without changing the stored bytes or their digest.
    pub fn decodeExit(row: DeferredRow, allocator: Allocator) ExitError!OwnedExit {
        return OwnedExit.parse(allocator, row.exit_json);
    }
};

pub const DeferredInput = struct {
    address: DeferredAddress,
    exit_json: []const u8,
    metadata_json: ?[]const u8 = null,
    completed_at_ms: i64,
};

pub const DeferredDigest = struct { exit: [64]u8, metadata: ?[64]u8 };
pub const Completion = struct { row: DeferredRow, digest: DeferredDigest };
pub const CompleteDeferredOutcome = union(enum) { completed: Completion, existing: Completion, not_found };

pub const ClockRow = struct {
    address: ClockAddress,
    deferred_name: []const u8,
    due_at_ms: i64,
    completed_at_ms: ?i64 = null,
};
pub const ScheduleClockOutcome = union(enum) { scheduled: ClockRow, existing: ClockRow };
pub const CompleteClockOutcome = union(enum) { completed: ClockRow, already_completed: ClockRow, not_found };

pub const Scope = struct { flow_name: ?[]const u8 = null, execution_id: ?[]const u8 = null };
pub const FireOutcome = union(enum) {
    not_found,
    not_due,
    fired: struct { ready: CompleteDeferredOutcome, clock: CompleteClockOutcome },
};

pub fn Owned(comptime Data: type) type {
    return struct {
        arena: std.heap.ArenaAllocator,
        value: Data,

        pub fn deinit(owned: *@This()) void {
            owned.arena.deinit();
            owned.* = undefined;
        }
    };
}

pub fn Sweep(comptime T: type) type {
    return struct { rows: []const T, skipped: usize };
}

pub const ExitError = Allocator.Error || error{DecodeFailed};
pub const CauseReason = union(enum) { fail: ?Json, die: ?Json, interrupt: ?Json };
pub const Exit = union(enum) { success: ?Json, failure: []const CauseReason, value: Json };

pub const OwnedExit = struct {
    parsed: std.json.Parsed(Json),
    allocator: Allocator,
    value: Exit,

    fn parse(allocator: Allocator, raw: []const u8) ExitError!OwnedExit {
        const parsed = canonical.parseLegacyDocument(allocator, raw, .{ .max_bytes = raw.len }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.DecodeFailed,
        };
        errdefer parsed.deinit();
        const decoded = try decode(allocator, parsed.value);
        return .{ .parsed = parsed, .allocator = allocator, .value = decoded };
    }

    pub fn deinit(exit: *OwnedExit) void {
        if (exit.value == .failure) exit.allocator.free(exit.value.failure);
        exit.parsed.deinit();
        exit.* = undefined;
    }
};

fn decode(allocator: Allocator, raw: Json) Allocator.Error!Exit {
    if (!std.mem.eql(u8, tag(raw, "_id"), "Exit")) return .{ .value = raw };
    const kind = tag(raw, "_tag");
    if (std.mem.eql(u8, kind, "Success")) return .{ .success = raw.object.get("value") };
    if (!std.mem.eql(u8, kind, "Failure")) return .{ .value = raw };
    const cause = raw.object.get("cause") orelse return .{ .value = raw };
    if (cause != .object) return .{ .value = raw };
    var reasons = cause.object.get("reasons") orelse .null;
    if (reasons == .null) reasons = cause.object.get("failures") orelse .null;
    if (reasons != .array) return .{ .value = raw };
    var output: std.ArrayList(CauseReason) = .empty;
    defer output.deinit(allocator);
    for (reasons.array.items) |reason| {
        const kind_name = tag(reason, "_tag");
        if (std.mem.eql(u8, kind_name, "Fail")) {
            try output.append(allocator, .{ .fail = reason.object.get("error") });
        } else if (std.mem.eql(u8, kind_name, "Die")) {
            try output.append(allocator, .{ .die = reason.object.get("defect") });
        } else if (std.mem.eql(u8, kind_name, "Interrupt")) {
            const fiber = reason.object.get("fiberId") orelse .null;
            try output.append(allocator, .{ .interrupt = if (fiber == .integer or fiber == .float) fiber else null });
        }
    }
    return .{ .failure = try output.toOwnedSlice(allocator) };
}

fn tag(value: Json, field: []const u8) []const u8 {
    if (value != .object) return "";
    const member = value.object.get(field) orelse return "";
    return if (member == .string) member.string else "";
}
