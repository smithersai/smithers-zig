//! Replay-stable action identity from @smthrs/flow/Action/StepIdentity.
const std = @import("std");
const crypto = @import("crypto.zig");
const keys = @import("keys.zig");

pub const IdentityError = keys.KeyDerivationError || error{InvalidIdentity};
const max_safe_integer = (1 << 53) - 1;

pub const AllocationIdentity = struct {
    kind: enum { action, internal },
    name: []const u8,
    idempotency: ?Idempotency = null,
    site: ?[]const u8 = null,

    pub const Idempotency = union(enum) { string: []const u8, object: std.json.ObjectMap };
};

pub const Invocation = struct {
    run_id: []const u8,
    parent_scope: ?[]const u8 = null,
    ordinal: u64,
    tier: enum { unsealed, compensable, irreversible },
};

pub const Ordinals = struct {
    context: ?*anyopaque,
    next: *const fn (?*anyopaque, std.mem.Allocator, []const u8) IdentityError!u64,
};

pub const InternalInvocation = struct {
    run_id: []const u8,
    name: []const u8,
    parent_scope: ?[]const u8 = null,
    include_attempt: bool = false,
    attempt: u64 = 0,
};

/// Allocates an ordinal within the caller's declaration and selected parent scope.
pub fn internalKey(allocator: std.mem.Allocator, digest: crypto.Digest, ordinals: Ordinals, invocation: InternalInvocation) IdentityError!keys.StoredKey {
    if (invocation.run_id.len == 0 or !std.unicode.utf8ValidateSlice(invocation.run_id)) return error.InvalidIdentity;
    var buffer: [32]u8 = undefined;
    const parent = invocation.parent_scope orelse (if (invocation.include_attempt)
        std.fmt.bufPrint(&buffer, "attempt:{d}", .{invocation.attempt}) catch return error.InvalidIdentity
    else
        null);
    const scope = try allocationScope(allocator, digest, .{
        .kind = .internal,
        .name = invocation.name,
        .idempotency = if (parent) |name| .{ .string = name } else null,
    });
    defer allocator.free(scope);
    const ordinal = try ordinals.next(ordinals.context, allocator, scope);
    const identity = try std.json.Stringify.valueAlloc(allocator, [2]?[]const u8{ invocation.name, parent }, .{});
    defer allocator.free(identity);
    return invocationKey(allocator, digest, .{
        .run_id = invocation.run_id,
        .ordinal = ordinal,
        .tier = .unsealed,
        .parent_scope = identity,
    });
}

/// Returns the exact allocation scope. String lengths use JS UTF-16 code units.
pub fn allocationScope(
    allocator: std.mem.Allocator,
    digest: crypto.Digest,
    identity: AllocationIdentity,
) IdentityError![]u8 {
    return allocationScopeDiagnosed(allocator, digest, identity, null);
}

pub fn allocationScopeDiagnosed(
    allocator: std.mem.Allocator,
    digest: crypto.Digest,
    identity: AllocationIdentity,
    issue: ?*?keys.KeyDerivationFailure,
) IdentityError![]u8 {
    if (issue) |out| out.* = null;
    var output: std.Io.Writer.Allocating = .init(allocator);
    defer output.deinit();
    const name_len = std.unicode.calcUtf16LeLen(identity.name) catch return error.InvalidIdentity;
    output.writer.print("{t}/{d}:{s}", .{ identity.kind, name_len, identity.name }) catch return error.OutOfMemory;
    if (identity.idempotency) |value| switch (value) {
        .string => |s| {
            const hash = digest.digestText(s) catch |err| switch (err) {
                error.DigestFailed => return error.DigestFailed,
                error.InvalidText, error.InvalidDigest => return error.InvalidIdentity,
            };
            output.writer.print("/s:{s}", .{&hash}) catch return error.OutOfMemory;
        },
        .object => |object| {
            var fields: std.json.ObjectMap = .{};
            defer fields.deinit(allocator);
            try fields.put(allocator, "kind", .{ .string = "declaration" });
            try fields.put(allocator, "input", .{ .object = object });
            const material: std.json.Value = .{ .object = fields };
            const key = if (issue) |out| switch (try keys.deriveDetailed(allocator, digest, material)) {
                .key => |value_key| value_key,
                .refused => |failure| {
                    out.* = failure;
                    return switch (failure.code) {
                        .digest_failed => error.DigestFailed,
                        .canonicalization_failed => error.CanonicalizationFailed,
                    };
                },
            } else try keys.deriveKey(allocator, digest, material);
            output.writer.print("/c:{s}", .{&key.text()}) catch return error.OutOfMemory;
        },
    };
    if (identity.site) |site| {
        const site_len = std.unicode.calcUtf16LeLen(site) catch return error.InvalidIdentity;
        output.writer.print("/g:{d}:{s}", .{ site_len, site }) catch return error.OutOfMemory;
    }
    return output.toOwnedSlice();
}

pub fn invocationKey(
    allocator: std.mem.Allocator,
    digest: crypto.Digest,
    invocation: Invocation,
) IdentityError!keys.StoredKey {
    if (invocation.run_id.len == 0 or invocation.ordinal > max_safe_integer) return error.InvalidIdentity;
    var fields: std.json.ObjectMap = .{};
    defer fields.deinit(allocator);
    try fields.put(allocator, "kind", .{ .string = "invocation" });
    try fields.put(allocator, "runId", .{ .string = invocation.run_id });
    try fields.put(allocator, "ordinal", .{ .integer = @intCast(invocation.ordinal) });
    try fields.put(allocator, "tier", .{ .string = @tagName(invocation.tier) });
    if (invocation.parent_scope) |parent| {
        if (parent.len == 0) return error.InvalidIdentity;
        try fields.put(allocator, "parentScope", .{ .string = parent });
    }
    return keys.deriveKey(allocator, digest, .{ .object = fields });
}

test "allocation scope uses UTF-16 lengths and separates sites and key types" {
    const allocator = std.testing.allocator;
    const identity: AllocationIdentity = .{ .kind = .action, .name = "🚀/s:", .site = "β🪐" };
    const site = try allocationScope(allocator, .standard, identity);
    defer allocator.free(site);
    try std.testing.expectEqualStrings("action/5:🚀/s:/g:3:β🪐", site);
    const text = try allocationScope(allocator, .standard, .{
        .kind = .action,
        .name = "step",
        .idempotency = .{ .string = "{}" },
    });
    defer allocator.free(text);
    const object = try allocationScope(allocator, .standard, .{
        .kind = .action,
        .name = "step",
        .idempotency = .{ .object = .{} },
    });
    defer allocator.free(object);
    try std.testing.expect(std.mem.startsWith(u8, text, "action/4:step/s:"));
    const wire = "{\"input\":{},\"kind\":\"declaration\"}";
    const expected = "key1_" ++ try crypto.Digest.standard.digestText(wire);
    try std.testing.expectEqualStrings(expected, object["action/4:step/c:".len..]);
}

test "invocation identity matches the pinned wire payload" {
    const allocator = std.testing.allocator;
    const key = try invocationKey(allocator, .standard, .{
        .run_id = "run-a",
        .ordinal = 7,
        .tier = .compensable,
        .parent_scope = "action/1:a",
    });
    const wire =
        "{\"kind\":\"invocation\",\"ordinal\":7,\"parentScope\":\"action/1:a\",\"runId\":\"run-a\",\"tier\":\"compensable\"}";
    try std.testing.expectEqual(try crypto.Digest.standard.digestText(wire), key.hash);
    try std.testing.expectError(error.InvalidIdentity, invocationKey(allocator, .standard, .{
        .run_id = "run-a",
        .ordinal = 1,
        .tier = .unsealed,
        .parent_scope = "",
    }));
}
