//! Exact PlanMergeStore schema and JSON field order.
const std = @import("std");
const plan_model = @import("../plan/model.zig");
const input_wire = @import("plan_input_snapshot.zig");

const Allocator = std.mem.Allocator;
pub const Error = Allocator.Error || error{InvalidDecision};
pub const maximum_nodes = plan_model.maximum_nodes;
pub const maximum_characters = input_wire.maximum_characters;
pub const maximum_bytes = input_wire.maximum_bytes;

pub const Identity = struct {
    run_id: []const u8,
    plan_id: []const u8,
    base_digest: []const u8,
    environment_digest: []const u8,

    pub fn valid(identity: Identity) bool {
        for ([_][]const u8{ identity.run_id, identity.plan_id, identity.base_digest, identity.environment_digest }) |text| {
            if (!isSqlText(text)) return false;
        }
        return true;
    }
};

pub const Intent = struct {
    version: u8,
    nodeId: []const u8,
    nodeKey: []const u8,
    dispatchKey: []const u8,
    attempts: u53,
    rebases: u53,
    peers: []const []const u8,
};

pub const Completion = struct {
    version: u8,
    generation: u53,
    parentDigest: []const u8,
    planDigest: []const u8,
    mergeId: []const u8,
    mergeKey: []const u8,
    winners: []const []const u8,

    pub fn eql(left: Completion, right: Completion) bool {
        return left.version == right.version and left.generation == right.generation and
            same(left.parentDigest, right.parentDigest) and same(left.planDigest, right.planDigest) and
            same(left.mergeId, right.mergeId) and same(left.mergeKey, right.mergeKey) and namesEqual(left.winners, right.winners);
    }
};

pub const Decision = struct { intent: Intent, completion: ?Completion = null };

pub fn encode(arena: Allocator, value: anytype) Error![]u8 {
    try validate(arena, value);
    var counter: std.Io.Writer.Discarding = .init(&.{});
    std.json.Stringify.value(value, .{}, &counter.writer) catch return error.InvalidDecision;
    if (counter.fullCount() > maximum_bytes) return error.InvalidDecision;
    const bytes = try std.json.Stringify.valueAlloc(arena, value, .{});
    errdefer arena.free(bytes);
    try checkSize(bytes);
    return bytes;
}

pub fn decode(comptime T: type, arena: Allocator, bytes: []const u8) Error!T {
    try checkSize(bytes);
    const value = std.json.parseFromSliceLeaky(T, arena, bytes, .{ .allocate = .alloc_always }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidDecision,
    };
    try validate(arena, value);
    return value;
}

pub fn checkSize(bytes: []const u8) Error!void {
    input_wire.checkSize(bytes) catch return error.InvalidDecision;
}

pub fn subset(allocator: Allocator, names: []const []const u8, peers: []const []const u8) Allocator.Error!bool {
    if (names.len == 0) return true;
    if (names.len > peers.len) return false;
    var admitted: std.StringHashMapUnmanaged(void) = .empty;
    defer admitted.deinit(allocator);
    try admitted.ensureTotalCapacity(allocator, @intCast(peers.len));
    for (peers) |peer| admitted.putAssumeCapacity(peer, {});
    for (names) |name| if (!admitted.contains(name)) return false;
    return true;
}

pub fn isSqlText(text: []const u8) bool {
    return input_wire.nonEmpty(text) and std.mem.indexOfScalar(u8, text, 0) == null;
}

pub fn same(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}

fn validate(allocator: Allocator, value: anytype) Error!void {
    if (value.version != 1) return error.InvalidDecision;
    switch (@TypeOf(value)) {
        Intent => {
            if (!isSqlText(value.nodeId) or !input_wire.nonEmpty(value.nodeKey) or
                !input_wire.nonEmpty(value.dispatchKey) or value.attempts == 0) return error.InvalidDecision;
            try validateNames(allocator, value.peers, value.nodeId);
        },
        Completion => {
            if (value.generation == 0 or !isSqlText(value.mergeId) or !isSqlText(value.mergeKey) or
                !input_wire.nonEmpty(value.parentDigest) or !isSqlText(value.planDigest)) return error.InvalidDecision;
            try validateNames(allocator, value.winners, null);
        },
        else => @compileError("expected merge intent or completion"),
    }
}

fn validateNames(allocator: Allocator, names: []const []const u8, excluded: ?[]const u8) Error!void {
    if (names.len > maximum_nodes) return error.InvalidDecision;
    var seen: std.StringHashMapUnmanaged(void) = .empty;
    defer seen.deinit(allocator);
    try seen.ensureTotalCapacity(allocator, @intCast(names.len));
    for (names) |name| {
        if (!input_wire.nonEmpty(name)) return error.InvalidDecision;
        if (excluded) |id| if (same(name, id)) return error.InvalidDecision;
        if ((try seen.getOrPut(allocator, name)).found_existing) return error.InvalidDecision;
    }
}

fn namesEqual(left: []const []const u8, right: []const []const u8) bool {
    if (left.len != right.len) return false;
    for (left, right) |a, b| if (!same(a, b)) return false;
    return true;
}

test "merge wire matches the pinned field order and validates peer identity" {
    var store: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer store.deinit();
    const arena = store.allocator();
    const intent: Intent = .{ .version = 1, .nodeId = "stopped", .nodeKey = "key", .dispatchKey = "dispatch", .attempts = 1, .rebases = 0, .peers = &.{"peer"} };
    const literal = "{\"version\":1,\"nodeId\":\"stopped\",\"nodeKey\":\"key\",\"dispatchKey\":\"dispatch\",\"attempts\":1,\"rebases\":0,\"peers\":[\"peer\"]}";
    try std.testing.expectEqualStrings(literal, try encode(arena, intent));
    const decoded = try decode(Intent, arena, literal);
    try std.testing.expectEqualStrings("peer", decoded.peers[0]);
    var self = intent;
    self.peers = &.{self.nodeId};
    try std.testing.expectError(error.InvalidDecision, encode(arena, self));
    self.peers = &.{ "peer", "peer" };
    try std.testing.expectError(error.InvalidDecision, encode(arena, self));
    try std.testing.expectError(error.InvalidDecision, decode(Intent, arena, "{\"version\":1,\"nodeId\":\"stopped\",\"nodeKey\":\"key\",\"dispatchKey\":\"dispatch\",\"attempts\":1,\"rebases\":0,\"peers\":[],\"extra\":true}"));
}
