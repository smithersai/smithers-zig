//! Closure-free authoring nodes. The flow runtime binds their declarations and operations.
const std = @import("std");
const model = @import("model.zig");
const wire = @import("wire.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;

pub const Error = Allocator.Error || error{
    GraphTooDeep,
    InvalidPriority,
    InvalidPayload,
    InvalidAllMember,
    InvalidJoin,
    InvalidNode,
    PlanTooLarge,
};

pub const CallMode = enum { inline_call, boundary, handoff };
pub const RaceMode = enum { race, any, quorum };
pub const FunctionIdentity = struct {
    algorithm: enum { @"sha256-source-ephemeral/v4", @"sha256-source-captures/v5", @"static-node/v1" },
    digest: []const u8,
    resume_digest: ?[]const u8 = null,
};

pub const Payload = union(enum) {
    json: Json,
    reference: struct { node: []const u8, path: []const []const u8 = &.{} },
    array: []const Payload,
    object: []const Member,

    pub const Member = struct { name: []const u8, value: Payload };
};

pub const Node = struct {
    priority: ?i64 = null,
    ast: Ast,

    pub const Member = struct { name: []const u8, node: *const Node };

    pub const Ast = union(enum) {
        succeed: Payload,
        fail: Payload,
        action_call: struct { action: []const u8, payload: Payload },
        flow_call: struct { flow: []const u8, mode: CallMode, payload: Payload },
        all: []const Member,
        race: struct { mode: RaceMode, count: usize = 1, nodes: []const Member },
        map: struct { first: *const Node, mapper: FunctionIdentity },
        and_then: struct { first: *const Node, continuation: FunctionIdentity, next: ?*const Node = null },
        branch: struct {
            subject: []const u8,
            first: *const Node,
            predicate: FunctionIdentity,
            then: *const Node,
            else_: *const Node,
        },
        catch_: struct {
            subject: []const u8,
            protected: *const Node,
            failure: *const Node,
            filter: ?Json = null,
            filter_identity: ?FunctionIdentity = null,
            filter_representation: ?Json = null,
        },
    };

    /// The caller provides an arena for the JSON containers and keeps its input payload data alive.
    pub fn toValue(node: *const Node, arena: Allocator) Error!Json {
        var encoder: Encoder = .{ .arena = arena };
        return encoder.encode(node, 0);
    }
};

const Encoder = struct {
    arena: Allocator,
    nodes: usize = 0,
    payloads: usize = 0,

    fn encode(encoder: *Encoder, node: *const Node, depth: usize) Error!Json {
        if (depth > 512) return error.GraphTooDeep;
        encoder.nodes += 1;
        if (encoder.nodes > model.maximum_nodes) return error.PlanTooLarge;
        var value = try encoder.body(node.ast, depth);
        if (node.priority) |priority| {
            if (@abs(priority) > model.max_safe_integer) return error.InvalidPriority;
            try value.object.put(encoder.arena, "priority", .{ .integer = priority });
        }
        return value;
    }

    fn body(encoder: *Encoder, ast: Node.Ast, depth: usize) Error!Json {
        const arena = encoder.arena;
        return switch (ast) {
            .succeed => |value| tagged(arena, "Succeed", "value", try encoder.payload(value, 0)),
            .fail => |value| tagged(arena, "Fail", "error", try encoder.payload(value, 0)),
            .action_call => |call| encoder.callValue("ActionCall", "action", call.action, call.payload),
            .flow_call => |call| blk: {
                const mode = if (call.mode == .inline_call) "inline" else @tagName(call.mode);
                var value = try encoder.callValue("FlowCall", "flow", call.flow, call.payload);
                try value.object.put(arena, "mode", wire.str(mode));
                break :blk value;
            },
            .all => |children| tagged(arena, "All", "nodes", try encoder.members(children, depth + 1)),
            .race => |race| blk: {
                const limit = if (race.mode == .quorum) race.nodes.len else @min(1, race.nodes.len);
                if (race.count == 0 or race.count > limit or race.nodes.len > model.maximum_nodes) {
                    return error.InvalidJoin;
                }
                const children = encoder.members(race.nodes, depth + 1) catch |err| switch (err) {
                    error.InvalidAllMember => return error.InvalidJoin,
                    else => |other| return other,
                };
                break :blk wire.object(arena, &.{
                    .{ .name = "_tag", .value = wire.str("Race") },
                    .{ .name = "mode", .value = wire.str(@tagName(race.mode)) },
                    .{ .name = "count", .value = .{ .integer = @intCast(race.count) } },
                    .{ .name = "nodes", .value = children },
                });
            },
            .map => |map| wire.object(arena, &.{
                .{ .name = "_tag", .value = wire.str("Map") },
                .{ .name = "first", .value = try encoder.encode(map.first, depth + 1) },
                .{ .name = "mapper", .value = try identity(arena, map.mapper) },
            }),
            .and_then => |continuation| blk: {
                var value = try wire.object(arena, &.{
                    .{ .name = "_tag", .value = wire.str("AndThen") },
                    .{ .name = "first", .value = try encoder.encode(continuation.first, depth + 1) },
                    .{ .name = "continuation", .value = try identity(arena, continuation.continuation) },
                });
                if (continuation.next) |next| {
                    try value.object.put(arena, "next", try encoder.encode(next, depth + 1));
                }
                break :blk value;
            },
            .branch => |branch| wire.object(arena, &.{
                .{ .name = "_tag", .value = wire.str("Branch") },
                .{ .name = "subject", .value = wire.str(branch.subject) },
                .{ .name = "first", .value = try encoder.encode(branch.first, depth + 1) },
                .{ .name = "predicate", .value = try identity(arena, branch.predicate) },
                .{ .name = "then", .value = try encoder.encode(branch.then, depth + 1) },
                .{ .name = "else", .value = try encoder.encode(branch.else_, depth + 1) },
            }),
            .catch_ => |recover| blk: {
                var value = try wire.object(arena, &.{
                    .{ .name = "_tag", .value = wire.str("Catch") },
                    .{ .name = "subject", .value = wire.str(recover.subject) },
                    .{ .name = "protected", .value = try encoder.encode(recover.protected, depth + 1) },
                    .{ .name = "failure", .value = try encoder.encode(recover.failure, depth + 1) },
                });
                if (recover.filter) |filter| try value.object.put(arena, "filter", filter);
                if (recover.filter_identity) |filter| {
                    try value.object.put(arena, "filterIdentity", try identity(arena, filter));
                }
                if (recover.filter_representation) |representation| {
                    try value.object.put(arena, "filterRepresentation", representation);
                }
                break :blk value;
            },
        };
    }

    fn members(encoder: *Encoder, values: []const Node.Member, depth: usize) Error!Json {
        var map: std.json.ObjectMap = .empty;
        for (values) |member| {
            if (!std.unicode.utf8ValidateSlice(member.name)) return error.InvalidAllMember;
            const slot = try map.getOrPut(encoder.arena, member.name);
            if (slot.found_existing) return error.InvalidAllMember;
            slot.value_ptr.* = try encoder.encode(member.node, depth);
        }
        return .{ .object = map };
    }

    fn callValue(encoder: *Encoder, tag: []const u8, field: []const u8, name: []const u8, data: Payload) Error!Json {
        if (name.len == 0 or !std.unicode.utf8ValidateSlice(name)) return error.InvalidNode;
        return wire.object(encoder.arena, &.{
            .{ .name = "_tag", .value = wire.str(tag) },
            .{ .name = field, .value = wire.str(name) },
            .{ .name = "payload", .value = try encoder.payload(data, 0) },
        });
    }

    fn payload(encoder: *Encoder, data: Payload, depth: usize) Error!Json {
        if (depth > 512) return error.InvalidPayload;
        encoder.payloads += 1;
        if (encoder.payloads > 1_000_000) return error.PlanTooLarge;
        const arena = encoder.arena;
        return switch (data) {
            .json => |value| value,
            .reference => |ref| wire.object(arena, &.{
                .{ .name = "_tag", .value = wire.str("PlannedReference") },
                .{ .name = "node", .value = wire.str(ref.node) },
                .{ .name = "path", .value = try wire.strings(arena, ref.path) },
            }),
            .array => |items| blk: {
                if (items.len +| encoder.payloads > 1_000_000) return error.PlanTooLarge;
                const result = try wire.array(arena, items.len);
                for (items, result.array.items) |item, *slot| slot.* = try encoder.payload(item, depth + 1);
                break :blk result;
            },
            .object => |fields| blk: {
                var out: std.json.ObjectMap = .empty;
                for (fields) |field| {
                    const slot = try out.getOrPut(arena, field.name);
                    if (slot.found_existing) return error.InvalidPayload;
                    slot.value_ptr.* = try encoder.payload(field.value, depth + 1);
                }
                break :blk .{ .object = out };
            },
        };
    }
};

fn identity(arena: Allocator, input: FunctionIdentity) Error!Json {
    if (!digestValid(input.digest)) return error.InvalidNode;
    var out = try wire.object(arena, &.{
        .{ .name = "_tag", .value = wire.str("FunctionIdentity") },
        .{ .name = "algorithm", .value = wire.str(@tagName(input.algorithm)) },
        .{ .name = "digest", .value = wire.str(input.digest) },
    });
    if (input.resume_digest) |digest| {
        if (!digestValid(digest)) return error.InvalidNode;
        try out.object.put(arena, "resumeDigest", wire.str(digest));
    }
    return out;
}

fn digestValid(input: []const u8) bool {
    if (input.len != 64) return false;
    for (input) |c| switch (c) {
        '0'...'9', 'a'...'f' => {},
        else => return false,
    };
    return true;
}

fn tagged(arena: Allocator, tag: []const u8, field: []const u8, value: Json) Error!Json {
    return wire.object(arena, &.{
        .{ .name = "_tag", .value = wire.str(tag) },
        .{ .name = field, .value = value },
    });
}

test "both static branch arms and planned references survive the authoring wire projection" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const distinct = Node{ .ast = .{ .fail = .{ .json = .null } } };
    const ready = Node{ .ast = .{ .succeed = .{ .json = .{ .bool = true } } } };
    const dispatch = Node{ .priority = 3, .ast = .{ .action_call = .{
        .action = "Deploy",
        .payload = .{ .reference = .{ .node = "branch/subject/1", .path = &.{"branch"} } },
    } } };
    const root: Node = .{ .ast = .{ .branch = .{
        .subject = "branch/subject/1",
        .first = &ready,
        .predicate = .{
            .algorithm = .@"sha256-source-captures/v5",
            .digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        },
        .then = &dispatch,
        .else_ = &distinct,
    } } };
    const projected = try root.toValue(arena.allocator());
    const pass = projected.object.get("then").?.object;
    const fail = projected.object.get("else").?.object;
    try std.testing.expectEqualStrings("Fail", fail.get("_tag").?.string);
    try std.testing.expectEqualStrings("PlannedReference", pass.get("payload").?.object.get("_tag").?.string);
    try std.testing.expectEqual(@as(i64, 3), pass.get("priority").?.integer);
}
