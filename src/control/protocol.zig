//! The run listing subset of the pinned Smithers ControlSchema.
const std = @import("std");
const json = @import("../rpc/json.zig");
const canonical = @import("../canonical.zig");

pub const max_limit = 500;
pub const default_limit = 100;
pub const max_safe_integer = json.max_safe_integer;
pub const Status = enum {
    accepted,
    running,
    parked,
    @"waiting-approval",
    cancelled,
    completed,
    failed,

    pub fn terminal(status: Status) bool {
        return switch (status) {
            .cancelled, .completed, .failed => true,
            else => false,
        };
    }
};
pub const Order = enum { newest, oldest };
pub const Actor = @import("../run_store.zig").LaunchActor;
pub const Principal = struct { actor: Actor, stamped_at: i64 };
pub const Access = struct { principal: Principal, sees_all_runs: bool = false };
pub const Launcher = struct {
    id: []const u8,
    kind: ?[]const u8 = null,

    pub fn admits(launcher: Launcher, candidate: ?Actor) bool {
        const actor = candidate orelse return false;
        if (!std.mem.eql(u8, actor.id, launcher.id)) return false;
        const kind = launcher.kind orelse return true;
        return std.mem.eql(u8, actor.kind, kind);
    }
};

pub const Filters = struct {
    runId: ?[]const u8 = null,
    flowId: ?[]const u8 = null,
    status: ?Status = null,
    terminal: ?bool = null,
    principalId: ?[]const u8 = null,
    parentRunId: ?[]const u8 = null,
    lineageId: ?[]const u8 = null,
    since: ?f64 = null,
    until: ?f64 = null,
    triggerId: ?[]const u8 = null,
};

pub const List = struct {
    filters: Filters = .{},
    order: ?Order = null,
    cursor: ?[]const u8 = null,
    limit: usize = default_limit,

    pub fn decode(value: json.Json) error{InvalidPayload}!List {
        const record = try json.object(value);
        if (!std.mem.eql(u8, try json.field(record, "_tag"), "runs")) return error.InvalidPayload;
        var request: List = .{
            .order = try parseOptional(Order, record, "order"),
            .cursor = try json.optional(record, "cursor"),
        };
        if (record.get("limit")) |limit| {
            const count = try json.integer(limit);
            if (count < 1 or count > max_limit) return error.InvalidPayload;
            request.limit = @intCast(count);
        }
        if (record.get("filters")) |filters| {
            const fields = try json.object(filters);
            const terminal = fields.get("terminal");
            if (terminal != null and terminal.? != .bool) return error.InvalidPayload;
            request.filters = .{
                .runId = try json.optional(fields, "runId"),
                .flowId = try json.optional(fields, "flowId"),
                .status = try parseOptional(Status, fields, "status"),
                .terminal = if (terminal) |v| v.bool else null,
                .principalId = try json.optional(fields, "principalId"),
                .parentRunId = try json.optional(fields, "parentRunId"),
                .lineageId = try json.optional(fields, "lineageId"),
                .since = try parseOptional(f64, fields, "since"),
                .until = try parseOptional(f64, fields, "until"),
                .triggerId = try json.optional(fields, "triggerId"),
            };
        }
        return request;
    }

    pub fn fingerprint(request: List, allocator: std.mem.Allocator, launcher: ?Launcher) canonical.CanonicalError![]u8 {
        const filters = request.filters;
        var values: [12]json.Json = .{
            optionalValue(filters.runId),                                           optionalValue(filters.flowId),
            optionalValue(if (filters.status) |status| @tagName(status) else null), optionalValue(filters.parentRunId),
            optionalValue(filters.lineageId),
        } ++ @as([7]json.Json, undefined);
        var count: usize = 5;
        if (filters.terminal != null or request.order != null) {
            values[count..][0..2].* = .{
                if (filters.terminal) |value| .{ .bool = value } else .null,
                optionalValue(if (request.order) |order| @tagName(order) else null),
            };
            count += 2;
        }
        if (filters.since != null or filters.until != null or filters.triggerId != null) {
            values[count..][0..3].* = .{
                if (filters.since) |value| .{ .float = value } else .null,
                if (filters.until) |value| .{ .float = value } else .null,
                optionalValue(filters.triggerId),
            };
            count += 3;
        }
        if (launcher) |scope| {
            values[count..][0..2].* = .{ .{ .string = scope.id }, optionalValue(scope.kind) };
            count += 2;
        }
        var array: std.json.Array = .init(allocator);
        array.items = values[0..count];
        return canonical.serialize(allocator, .{ .array = array });
    }
};

fn parseOptional(comptime T: type, record: json.Object, key: []const u8) error{InvalidPayload}!?T {
    const value = record.get(key) orelse return null;
    if (T == f64) {
        const number: f64 = switch (value) {
            .integer => |n| @floatFromInt(n),
            .float => |n| n,
            else => return error.InvalidPayload,
        };
        if (!std.math.isFinite(number)) return error.InvalidPayload;
        return number;
    }
    if (std.meta.stringToEnum(T, try json.string(value))) |tag| return tag;
    return error.InvalidPayload;
}

fn optionalValue(text: ?[]const u8) json.Json {
    return if (text) |value| .{ .string = value } else .null;
}

pub const Key = struct {
    source: u1,
    sequence: u64,
    createdAt: u64,
    runId: []const u8,

    pub fn compare(a: Key, b: Key, order: ?Order) std.math.Order {
        if (order == .newest) return Key.ascending(b, a, true);
        return Key.ascending(a, b, order != null);
    }

    fn ascending(a: Key, b: Key, time_first: bool) std.math.Order {
        if (time_first and a.createdAt != b.createdAt) return std.math.order(a.createdAt, b.createdAt);
        if (a.source != b.source) return std.math.order(a.source, b.source);
        if (a.sequence != b.sequence) return std.math.order(a.sequence, b.sequence);
        if (a.createdAt != b.createdAt) return std.math.order(a.createdAt, b.createdAt);
        return std.mem.order(u8, a.runId, b.runId);
    }

    pub fn valid(key: Key) bool {
        return key.sequence <= max_safe_integer and key.createdAt <= max_safe_integer and key.runId.len != 0 and
            std.unicode.utf8ValidateSlice(key.runId);
    }
};

pub const Cursor = struct {
    version: u8,
    filters: []const u8,
    source: u1,
    sequence: u64,
    createdAt: u64,
    runId: []const u8,

    pub fn key(cursor: Cursor) Key {
        return .{ .source = cursor.source, .sequence = cursor.sequence, .createdAt = cursor.createdAt, .runId = cursor.runId };
    }

    pub fn encode(allocator: std.mem.Allocator, position: Key, filters: []const u8) std.mem.Allocator.Error![]u8 {
        const cursor: Cursor = .{
            .version = 1,
            .filters = filters,
            .source = position.source,
            .sequence = position.sequence,
            .createdAt = position.createdAt,
            .runId = position.runId,
        };
        return std.json.Stringify.valueAlloc(allocator, cursor, .{});
    }

    pub fn decode(allocator: std.mem.Allocator, input: []const u8) json.DecodeError!std.json.Parsed(Cursor) {
        const document = try json.parseTyped(Cursor, allocator, input, .{ .max_depth = 2, .max_tokens = 32 }, true);
        errdefer document.deinit();
        if (document.value.version != 1 or !document.value.key().valid()) return error.InvalidPayload;
        return document;
    }
};

pub const Summary = struct {
    runId: []const u8,
    flowId: []const u8,
    status: Status,
    executionObservation: enum { observed } = .observed,
    createdAt: u64,
    updatedAt: u64,
    planId: ?[]const u8 = null,
    planDigest: ?[]const u8 = null,
    executionDigest: ?[]const u8 = null,
    engineVersion: ?[]const u8 = null,
    launchedBy: ?Actor = null,
    parentRunId: ?[]const u8 = null,
    lineageId: ?[]const u8 = null,
    waitingReason: ?[]const u8 = null,
};

pub const ListResponse = struct {
    _tag: []const u8 = "runs",
    items: []const Summary = &.{},
    nextCursor: ?[]const u8 = null,
};

pub const DomainPage = union(enum) { page: json.Json, fail: ControlError };

pub const ControlError = union(enum) {
    Unauthorized: void,
    RunNotFound: []const u8,
    FlowNotFound: []const u8,
    ClaimLost: []const u8,
    CodeDrift: Drift,
    PlanNotFound: []const u8,
    PlanDenied: []const u8,
    LaunchFailed: []const u8,
    AlreadyResolved: []const u8,
    NotificationError: NotificationFailure,
    NoMatchingWait: struct { runId: []const u8, waitName: []const u8 },
    PlanDigestMismatch: PlanMismatch,
    EnvelopeMismatch: PlanMismatch,
    InvalidInput: []const u8,
    PersistenceError: []const u8,
    Unavailable: []const u8,

    pub const NotificationFailure = struct {
        code: @import("../notifications.zig").NotificationErrorCode,
        notificationId: []const u8,
        message: []const u8,
        path: ?[]const u8 = null,
    };
    pub const Drift = struct {
        runId: []const u8,
        flowId: []const u8,
        recorded: []const u8,
        current: ?[]const u8,
    };
    pub const PlanMismatch = struct { planId: []const u8, expected: []const u8, actual: []const u8 };

    pub fn encode(fault: ControlError, allocator: std.mem.Allocator) !json.Json {
        return switch (fault) {
            .Unauthorized => objectFrom(allocator, .{
                ._tag = "/control/Unauthorized",
                .code = "unauthorized",
                .message = "A valid bearer credential is required",
            }),
            .InvalidInput => |issue| objectFrom(allocator, .{ ._tag = "/control/InvalidInput", .code = "invalid_input", .issue = issue }),
            .NoMatchingWait => |wait| objectFrom(allocator, .{ ._tag = "/control/NoMatchingWait", .code = "no_matching_wait", .runId = wait.runId, .waitName = wait.waitName }),
            .RunNotFound => |id| objectFrom(allocator, .{ ._tag = "/control/RunNotFound", .code = "run_not_found", .runId = id }),
            .FlowNotFound => |id| objectFrom(allocator, .{ ._tag = "/control/FlowNotFound", .code = "flow_not_found", .flowId = id }),
            .ClaimLost => |id| objectFrom(allocator, .{ ._tag = "/control/ClaimLost", .code = "claim_lost", .runId = id }),
            .CodeDrift => |pin| objectFrom(allocator, .{
                ._tag = "/control/CodeDrift",
                .code = "code_drift",
                .runId = pin.runId,
                .flowId = pin.flowId,
                .recorded = pin.recorded,
                .current = pin.current,
            }),
            .PlanNotFound => |id| objectFrom(allocator, .{ ._tag = "/control/PlanNotFound", .code = "plan_not_found", .planId = id }),
            .PlanDenied => |id| objectFrom(allocator, .{ ._tag = "/control/PlanDenied", .code = "plan_denied", .planId = id }),
            .LaunchFailed => |id| objectFrom(allocator, .{ ._tag = "/control/LaunchFailed", .code = "launch_failed", .runId = id, .message = "The host could not admit the approved execution" }),
            .AlreadyResolved => |id| objectFrom(allocator, .{ ._tag = "/control/AlreadyResolved", .code = "already_resolved", .requestId = id }),
            .NotificationError => |notice| objectFrom(allocator, .{
                ._tag = "/notifications/NotificationError",
                .code = notice.code,
                .notificationId = notice.notificationId,
                .message = notice.message,
                .path = notice.path,
            }),
            .PlanDigestMismatch, .EnvelopeMismatch => |values| objectFrom(allocator, .{
                ._tag = if (fault == .PlanDigestMismatch) "/control/PlanDigestMismatch" else "/control/EnvelopeMismatch",
                .code = if (fault == .PlanDigestMismatch) "plan_digest_mismatch" else "envelope_mismatch",
                .planId = values.planId,
                .expected = values.expected,
                .actual = values.actual,
            }),
            .PersistenceError => |operation| objectFrom(allocator, .{
                ._tag = "/control/PersistenceError",
                .code = "persistence_failed",
                .operation = operation,
                .message = if (std.mem.eql(u8, operation, "cancel"))
                    "Could not record durable cancellation"
                else if (std.mem.eql(u8, operation, "NativeExecutionRead"))
                    "Cannot observe native executions"
                else if (std.mem.eql(u8, operation, "plan"))
                    "Could not commit the plan and its creation entry"
                else if (std.mem.eql(u8, operation, "run"))
                    "Could not commit the native run and its launch receipt"
                else if (std.mem.eql(u8, operation, "control.steer.notification"))
                    "Could not record the steering notification"
                else
                    "Could not read durable run state",
            }),
            .Unavailable => |feature| objectFrom(allocator, .{
                ._tag = "/control/Unavailable",
                .code = "unavailable",
                .feature = feature,
                .ticket = "smithers-zig control parity",
            }),
        };
    }
};

/// The caller owns `allocator` as an arena bounded by the control call.
pub fn objectFrom(allocator: std.mem.Allocator, source: anytype) !json.Json {
    const bytes = try std.json.Stringify.valueAlloc(allocator, source, .{ .emit_null_optional_fields = false });
    return std.json.parseFromSliceLeaky(json.Json, allocator, bytes, .{});
}

test "Control run cursor binds all optional dimensions while preserving the legacy fingerprint" {
    const allocator = std.testing.allocator;
    const base: List = .{};
    const legacy = try base.fingerprint(allocator, null);
    defer allocator.free(legacy);
    try std.testing.expectEqualStrings("[null,null,null,null,null]", legacy);
    const filtered: List = .{
        .filters = .{ .flowId = "flow", .status = .@"waiting-approval", .terminal = false, .since = 10, .triggerId = "schedule" },
        .order = .newest,
    };
    const fingerprint = try filtered.fingerprint(allocator, .{ .id = "person", .kind = "user" });
    defer allocator.free(fingerprint);
    try std.testing.expectEqualStrings("[null,\"flow\",\"waiting-approval\",null,null,false,\"newest\",10,null,\"schedule\",\"person\",\"user\"]", fingerprint);
    const key: Key = .{ .source = 1, .sequence = 0, .createdAt = 10, .runId = "run" };
    const wire = try Cursor.encode(allocator, key, fingerprint);
    defer allocator.free(wire);
    const parsed = try Cursor.decode(allocator, wire);
    defer parsed.deinit();
    try std.testing.expectEqualStrings(fingerprint, parsed.value.filters);
    try std.testing.expectEqual(.eq, key.compare(parsed.value.key(), .newest));
}
