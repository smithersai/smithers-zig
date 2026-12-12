//! Flow admission and the injected policy for naming executions.
const std = @import("std");
const crypto = @import("crypto.zig");
const engine = @import("engine.zig");
const keys = @import("keys.zig");
const plan = @import("plan.zig");

pub const ActionImplementations = @import("action_implementations.zig");
pub const ActionPlan = @import("action_plan.zig");
pub const Action = @import("action_declaration.zig");
pub const ActionPayload = @import("action_payload.zig");
pub const Fault = @import("flow_fault.zig");
pub const HumanTask = @import("human_task.zig");
pub const HumanTaskRuntime = @import("human_task_runtime.zig");
pub const Sleep = @import("flow_sleep.zig");
pub const SleepSql = @import("flow_sleep_sql.zig");
pub const WaitFor = @import("flow_wait_for.zig");
pub const WaitForSql = @import("flow_wait_for_sql.zig");
pub const DurableQueue = @import("flow_queue.zig");
pub const DurableQueueWorker = @import("flow_queue_worker.zig");

test {
    _ = ActionImplementations;
    _ = ActionPlan;
    _ = Action;
    _ = ActionPayload;
    _ = Fault;
    _ = HumanTask;
    _ = HumanTaskRuntime;
    _ = Sleep;
    _ = WaitFor;
    _ = DurableQueue;
}

const Allocator = std.mem.Allocator;
const Json = std.json.Value;

pub const ExecutionIdRequired = error{ExecutionIdRequired};
pub const FlowError = engine.RuntimeError || ExecutionIdRequired || error{ InvalidFlow, InvalidPayload };

pub const ExecutionIdSource = struct {
    context: ?*anyopaque,
    mint: *const fn (?*anyopaque, Allocator, std.Io, crypto.Digest, []const u8, Json) FlowError![]u8,

    pub const fresh: ExecutionIdSource = .{ .context = null, .mint = mintFresh };
    pub const derived: ExecutionIdSource = .{ .context = null, .mint = mintDerived };

    fn mintFresh(_: ?*anyopaque, allocator: Allocator, io: std.Io, _: crypto.Digest, _: []const u8, _: Json) FlowError![]u8 {
        var uuid: crypto.Uuid = undefined;
        io.randomSecure(&uuid.bytes) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            else => return error.ExecutionIdRequired,
        };
        uuid.bytes[6] = (uuid.bytes[6] & 0x0f) | 0x40;
        uuid.bytes[8] = (uuid.bytes[8] & 0x3f) | 0x80;
        return allocator.dupe(u8, &uuid.text());
    }

    fn mintDerived(
        _: ?*anyopaque,
        allocator: Allocator,
        _: std.Io,
        digest: crypto.Digest,
        tag: []const u8,
        payload: Json,
    ) FlowError![]u8 {
        const key = keys.deriveKey(allocator, digest, payload) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.ExecutionIdRequired,
        };
        return framedId(allocator, digest, tag, &key.text());
    }
};

pub const Flow = struct {
    tag: []const u8,
    context: ?*anyopaque,
    /// Receives caller input and returns the payload's durable JSON encoding in the arena.
    encode_payload: *const fn (?*anyopaque, Allocator, std.Io, Json) FlowError!Json,
    /// Resolves the pinned plan for this invocation before any effects are admitted.
    body: *const fn (?*anyopaque, Allocator, std.Io, crypto.Digest, Json) FlowError!plan.Plan,
    idempotency_key: ?*const fn (?*anyopaque, Allocator, Json) FlowError![]const u8 = null,

    pub const Admission = struct {
        execution_id: []u8,
        status: engine.Status,

        pub fn deinit(admission: *Admission, allocator: Allocator) void {
            allocator.free(admission.execution_id);
            admission.* = undefined;
        }
    };

    pub fn start(
        flow: Flow,
        runtime: engine.Runtime,
        ids: ExecutionIdSource,
        payload: Json,
        explicit_id: ?[]const u8,
    ) FlowError!Admission {
        if (flow.tag.len == 0 or !std.unicode.utf8ValidateSlice(flow.tag)) return error.InvalidFlow;
        var scratch = std.heap.ArenaAllocator.init(runtime.allocator);
        defer scratch.deinit();
        const encoded = try flow.encode_payload(flow.context, scratch.allocator(), runtime.io, payload);
        const id = try flow.executionId(runtime, ids, scratch.allocator(), encoded, explicit_id);
        errdefer runtime.allocator.free(id);
        var compiled = try flow.body(flow.context, runtime.allocator, runtime.io, runtime.digest, encoded);
        defer compiled.deinit();
        if (!std.mem.eql(u8, compiled.flow, flow.tag)) return error.InvalidFlow;
        return .{ .execution_id = id, .status = try runtime.admit(id, compiled, encoded) };
    }

    /// The caller's explicit identity wins even when the declaration has its own key.
    pub fn executionId(
        flow: Flow,
        runtime: engine.Runtime,
        ids: ExecutionIdSource,
        scratch: Allocator,
        encoded: Json,
        explicit: ?[]const u8,
    ) FlowError![]u8 {
        if (explicit) |id| {
            if (id.len == 0 or !std.unicode.utf8ValidateSlice(id)) return error.ExecutionIdRequired;
            return runtime.allocator.dupe(u8, id);
        }
        if (flow.idempotency_key) |select| {
            const key = try select(flow.context, scratch, encoded);
            return framedId(runtime.allocator, runtime.digest, flow.tag, key);
        }
        return ids.mint(ids.context, runtime.allocator, runtime.io, runtime.digest, flow.tag, encoded);
    }
};

/// Smithers hashes the UTF-8 JSON tuple so neither string can splice into the other.
pub fn framedId(allocator: Allocator, digester: crypto.Digest, tag: []const u8, key: []const u8) FlowError![]u8 {
    if (!std.unicode.utf8ValidateSlice(tag) or !std.unicode.utf8ValidateSlice(key)) {
        return error.ExecutionIdRequired;
    }
    const framed = try std.json.Stringify.valueAlloc(allocator, [2][]const u8{ tag, key }, .{});
    defer allocator.free(framed);
    const hash = digester.digest(framed) catch return error.ExecutionIdRequired;
    return allocator.dupe(u8, &hash);
}

test "derived IDs hash the same encoded payload and frame the flow tag" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const mint = ExecutionIdSource.derived.mint;
    const payload: Json = .{ .bool = true };
    const first = try mint(null, allocator, io, .standard, "flow", payload);
    defer allocator.free(first);
    const payload_key = try keys.deriveKey(allocator, .standard, payload);
    const expected = try framedId(allocator, .standard, "flow", &payload_key.text());
    defer allocator.free(expected);
    try std.testing.expectEqualStrings(expected, first);
    const other = try mint(null, allocator, io, .standard, "other", payload);
    defer allocator.free(other);
    try std.testing.expect(!std.mem.eql(u8, first, other));
    try std.testing.expectError(error.ExecutionIdRequired, mint(null, allocator, io, .standard, "flow", .{
        .float = std.math.inf(f64),
    }));
}

test "fresh IDs are independent version 4 UUIDs under injected I/O" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const mint = ExecutionIdSource.fresh.mint;
    const first = try mint(null, allocator, io, .standard, "flow", .null);
    defer allocator.free(first);
    const second = try mint(null, allocator, io, .standard, "flow", .null);
    defer allocator.free(second);
    try std.testing.expect(!std.mem.eql(u8, first, second));
    const uuid = try crypto.Uuid.parse(first);
    try std.testing.expectEqual(@as(u8, 4), uuid.bytes[6] >> 4);
    try std.testing.expectEqual(@as(u8, 2), uuid.bytes[8] >> 6);
}
