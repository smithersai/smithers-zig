//! FlowProxy operation addresses shared by HTTP and Effect-style RPC.
const std = @import("std");
const rpc = @import("../rpc/service.zig");
const json = @import("../rpc/json.zig");
const Allocator = std.mem.Allocator;

pub const Error = Allocator.Error || error{ FlowProxyCollision, InvalidFlowTag, InvalidProxyGroup };
pub const max_text_units = 4096;
pub const max_flows = 1024;
pub const Operation = enum { execute, discard, @"resume", interrupt };

pub const Flow = struct {
    tag: []const u8,
    payload: rpc.Validate,
    success: rpc.Validate,
    failure: rpc.Validate,
};

pub const Endpoint = struct {
    flow: Flow,
    operation: Operation,
    rpc_tag: []const u8,
    rpc_key: []const u8,
    http_path: []const u8,
};

pub const Group = struct {
    arena: std.heap.ArenaAllocator,
    entries: []const Endpoint,
    rpc_index: std.StringHashMapUnmanaged(usize),
    http_index: std.StringHashMapUnmanaged(usize),

    pub fn init(allocator: Allocator, flows: []const Flow, prefix: []const u8) Error!Group {
        if (flows.len == 0 or flows.len > max_flows or unitCount(prefix) == null) return error.InvalidProxyGroup;
        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        const store = arena.allocator();
        const kinds = std.enums.values(Operation);
        const entries = try store.alloc(Endpoint, flows.len * kinds.len);
        var names: std.StringHashMapUnmanaged(usize) = .empty;
        var paths: std.StringHashMapUnmanaged(usize) = .empty;
        for (flows, 0..) |definition, flow_index| {
            const units = unitCount(definition.tag) orelse return error.InvalidFlowTag;
            if (units == 0) return error.InvalidFlowTag;
            var flow = definition;
            flow.tag = try store.dupe(u8, definition.tag);
            const path = try encodePath(store, flow.tag, units);
            for (kinds, 0..) |operation, kind| {
                const index = flow_index * kinds.len + kind;
                const suffix = switch (operation) {
                    .execute => "",
                    .discard => "Discard",
                    .@"resume" => "Resume",
                    .interrupt => "Interrupt",
                };
                const rpc_tag = try std.mem.concat(store, u8, &.{ prefix, flow.tag, suffix });
                const key = try std.mem.concat(store, u8, &.{ "effect/rpc/Rpc/", rpc_tag });
                const http_path = if (operation == .execute) path else try std.mem.concat(store, u8, &.{ path, "/", @tagName(operation) });
                const address = try names.getOrPut(store, rpc_tag);
                if (address.found_existing) return error.FlowProxyCollision;
                address.value_ptr.* = index;
                const route = try paths.getOrPut(store, http_path);
                if (route.found_existing) return error.FlowProxyCollision;
                route.value_ptr.* = index;
                entries[index] = .{ .flow = flow, .operation = operation, .rpc_tag = rpc_tag, .rpc_key = key, .http_path = http_path };
            }
        }
        return .{ .arena = arena, .entries = entries, .rpc_index = names, .http_index = paths };
    }

    pub fn deinit(group: *Group) void {
        group.arena.deinit();
        group.* = undefined;
    }

    pub fn rpcEndpoint(group: *const Group, tag: []const u8) ?*const Endpoint {
        return &group.entries[group.rpc_index.get(tag) orelse return null];
    }

    pub fn httpEndpoint(group: *const Group, path: []const u8) ?*const Endpoint {
        return &group.entries[group.http_index.get(path) orelse return null];
    }
};

pub fn unitCount(text: []const u8) ?usize {
    if (text.len > 4 * max_text_units) return null;
    const units = json.utf16Length(text) orelse return null;
    return if (units <= max_text_units) units else null;
}

fn encodePath(allocator: Allocator, tag: []const u8, units: usize) Allocator.Error![]u8 {
    const start = "/flow-";
    const path = try allocator.alloc(u8, start.len + units * 4);
    @memcpy(path[0..start.len], start);
    var at = start.len;
    var points = std.unicode.Utf8View.initUnchecked(tag).iterator();
    while (points.nextCodepoint()) |value| {
        if (value <= 0xffff) {
            hex(path[at..][0..4], @intCast(value));
            at += 4;
            continue;
        }
        const astral = value - 0x10000;
        hex(path[at..][0..4], @intCast(0xd800 + (astral >> 10)));
        hex(path[at + 4 ..][0..4], @intCast(0xdc00 + (astral & 0x3ff)));
        at += 8;
    }
    return path;
}

fn hex(out: *[4]u8, unit: u16) void {
    const digits = "0123456789abcdef";
    out.* = .{ digits[(unit >> 12) & 15], digits[(unit >> 8) & 15], digits[(unit >> 4) & 15], digits[unit & 15] };
}
