//! Pinned Control mutation keys and intent fingerprints.
const std = @import("std");
const canonical = @import("../canonical.zig");
const crypto = @import("../crypto.zig");
const json = @import("../rpc/json.zig");
const protocol = @import("protocol.zig");

pub const Identity = struct {
    key: []const u8,
    fingerprint: []const u8,

    /// The returned strings and serialization scratch belong to the caller's arena.
    pub fn make(arena: std.mem.Allocator, digest: crypto.Digest, operation: []const u8, actor: protocol.Actor, key: []const u8, input: json.Json) !Identity {
        const stable_actor = try protocol.objectFrom(arena, actor);
        const actor_json = try canonical.serialize(arena, stable_actor);
        const actor_hash = try digest.digest(actor_json);
        const intent = try protocol.objectFrom(arena, .{ .operation = operation, .actor = stable_actor, .intent = input });
        const encoded = try canonical.serialize(arena, intent);
        const hash = try digest.digest(encoded);
        return .{
            .key = try std.fmt.allocPrint(arena, "{s}:actor:{s}:{s}", .{ operation, &actor_hash, key }),
            .fingerprint = try std.fmt.allocPrint(arena, "control-mutation:v2:{s}", .{&hash}),
        };
    }
};
