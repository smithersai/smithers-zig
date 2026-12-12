//! Pinned sealed ActionKey material, after declaration compilation.
const std = @import("std");
const capability = @import("../capability.zig");
const crypto = @import("../crypto.zig");
const keys = @import("../keys.zig");
const owner_lock = @import("../owned_flow_wait.zig");
const model = @import("../run_store_upstream/model.zig");
const wire = @import("../plan/wire.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
pub const Error = keys.KeyDerivationError || error{InvalidActionKey};
pub const Encoding = enum(u3) { v1 = 1, v2 = 2, v3 = 3, v4 = 4 };

pub const CacheEnvironment = struct {
    layers: []const []const u8,
    capabilities: []const Group,

    pub const Group = struct { name: []const u8, patterns: []const []const u8 };

    fn document(environment: CacheEnvironment, arena: Allocator) Error!Json {
        for (environment.layers) |layer| if (layer.len == 0) return error.InvalidActionKey;
        var groups: std.json.ObjectMap = .empty;
        for (environment.capabilities) |group| {
            if (group.name.len == 0 or groups.contains(group.name)) return error.InvalidActionKey;
            for (group.patterns) |pattern| if (pattern.len == 0) return error.InvalidActionKey;
            try groups.put(arena, group.name, try wire.strings(arena, group.patterns));
        }
        return wire.object(arena, &.{
            .{ .name = "layers", .value = try wire.strings(arena, environment.layers) },
            .{ .name = "capabilities", .value = .{ .object = groups } },
        });
    }
};

pub const CacheContext = struct {
    environment: CacheEnvironment,
    /// Supply the effective ceiling after the action's declared attenuation.
    ceiling: *const capability.CapabilitySet,
};

pub const Address = union(enum) { run: []const u8, cache: CacheContext };

pub const Declaration = union(enum) {
    caller: Json,
    /// The declaration key is compiled using the pinned schema identity for this encoding.
    declared: struct { action: []const u8, idempotency_key: []const u8, declaration_key: keys.StoredKey },
};

pub const Options = struct {
    encoding: Encoding = .v4,
    declaration: Declaration,
    implementation_version: ?[]const u8 = null,
    nondeterministic: bool = false,
    boundary: ?keys.StoredKey = null,
};

pub fn derive(allocator: Allocator, digest: crypto.Digest, execution: []const u8, input: Options) Error!keys.StoredKey {
    return deriveAddress(allocator, digest, .{ .run = execution }, input);
}

pub fn deriveAddress(allocator: Allocator, digest: crypto.Digest, address: Address, input: Options) Error!keys.StoredKey {
    if (address == .run and !model.identifier(address.run)) return error.InvalidActionKey;
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    const material: Json = switch (input.declaration) {
        .caller => |value| if (value == .object) value else return error.InvalidActionKey,
        .declared => |declared| value: {
            if (!owner_lock.validAddressPart(declared.action, 16 * 1024)) return error.InvalidActionKey;
            const key = declared.declaration_key.encode() catch return error.InvalidActionKey;
            var fields: std.json.ObjectMap = .{};
            try fields.put(scratch, "action", .{ .string = declared.action });
            try fields.put(scratch, "idempotencyKey", .{ .string = declared.idempotency_key });
            try fields.put(scratch, "declaration", .{ .string = try scratch.dupe(u8, &key) });
            break :value .{ .object = fields };
        },
    };
    var fields: std.json.ObjectMap = .{};
    const version = @backingInt(input.encoding);
    if (version >= 3) try fields.put(scratch, "keyEncoding", .{ .integer = version });
    try fields.put(scratch, "kind", .{ .string = @tagName(address) });
    try fields.put(scratch, "form", .{ .string = @tagName(input.declaration) });
    try fields.put(scratch, "input", material);
    switch (address) {
        .run => |execution| try fields.put(scratch, "runId", .{ .string = execution }),
        .cache => |scope| {
            try fields.put(scratch, "environment", try scope.environment.document(scratch));
            if (scope.ceiling.groups.len != 0) {
                try fields.put(scratch, "capabilityCeilings", try ceilingDocument(scratch, scope.ceiling.groups));
            }
        },
    }
    if (input.implementation_version) |value| try fields.put(scratch, "implementationVersion", .{ .string = value });
    if (input.nondeterministic) try fields.put(scratch, "nondeterministic", .{ .bool = true });
    if (input.boundary) |boundary| {
        const bytes = boundary.encode() catch return error.InvalidActionKey;
        try fields.put(scratch, "boundary", .{ .string = try scratch.dupe(u8, &bytes) });
    }
    return keys.deriveKey(scratch, digest, .{ .object = fields });
}

fn ceilingDocument(arena: Allocator, groups: []const capability.CapabilitySet.Group) Allocator.Error!Json {
    const output = try wire.array(arena, groups.len);
    for (groups, output.array.items) |group, *slot| {
        const entries = try wire.array(arena, group.len);
        for (group, entries.array.items) |pattern, *item| item.* = try wire.object(arena, &.{
            .{ .name = "action", .value = wire.str(@tagName(pattern.action)) },
            .{ .name = "resource", .value = wire.str(pattern.resource) },
        });
        slot.* = entries;
    }
    return output;
}
