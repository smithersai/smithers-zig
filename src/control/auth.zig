//! Injected per-call control authority.
const std = @import("std");
const protocol = @import("protocol.zig");
const wire = @import("../rpc/wire.zig");
const run_store = @import("../run_store.zig");
const crypto = @import("../crypto.zig");

pub const AuthError = std.Io.Cancelable || std.mem.Allocator.Error || error{ Unauthorized, AuthenticationFailed };
pub const Call = struct { authorization: ?[]const u8, tag: []const u8, payload: wire.Json };
pub const Authenticator = struct {
    context: ?*const anyopaque,
    authenticate: *const fn (?*const anyopaque, std.mem.Allocator, std.Io, Call) AuthError!protocol.Access,
};

pub const BearerAuthenticator = struct {
    expected: [32]u8,
    actor: protocol.Actor,
    sees_all_runs: bool,
    digest: crypto.Digest,
    clock: run_store.Clock,

    pub fn init(token: []const u8, actor: protocol.Actor, sees_all_runs: bool, digest: crypto.Digest, clock: run_store.Clock) (crypto.DigestError || error{InvalidCredential})!BearerAuthenticator {
        if (!validToken(token) or actor.id.len == 0 or actor.kind.len == 0 or
            !std.unicode.utf8ValidateSlice(actor.id) or !std.unicode.utf8ValidateSlice(actor.kind)) return error.InvalidCredential;
        return .{ .expected = try digest.hash(token), .actor = actor, .sees_all_runs = sees_all_runs, .digest = digest, .clock = clock };
    }

    pub fn service(auth: *const BearerAuthenticator) Authenticator {
        return .{ .context = auth, .authenticate = authenticate };
    }

    pub fn verifies(auth: *const BearerAuthenticator, header: ?[]const u8) crypto.DigestError!bool {
        const token = bearerCredential(header orelse return false) orelse return false;
        return std.crypto.timing_safe.eql([32]u8, auth.expected, try auth.digest.hash(token));
    }

    fn authenticate(context: ?*const anyopaque, _: std.mem.Allocator, io: std.Io, call: Call) AuthError!protocol.Access {
        const auth: *const BearerAuthenticator = @ptrCast(@alignCast(context.?));
        try io.checkCancel();
        const accepted = auth.verifies(call.authorization) catch return error.AuthenticationFailed;
        if (!accepted) return error.Unauthorized;
        const stamped = auth.clock.now_ms(auth.clock.context, io);
        if (stamped < 0 or stamped > protocol.max_safe_integer) return error.AuthenticationFailed;
        return .{ .principal = .{ .actor = auth.actor, .stamped_at = stamped }, .sees_all_runs = auth.sees_all_runs };
    }
};

pub fn bearerCredential(header: []const u8) ?[]const u8 {
    if (header.len <= 6 or !std.ascii.eqlIgnoreCase(header[0..6], "bearer") or
        (header[6] != ' ' and header[6] != '\t')) return null;
    const token = std.mem.trimStart(u8, header[6..], " \t");
    return if (validToken(token)) token else null;
}

fn validToken(token: []const u8) bool {
    if (token.len == 0 or !std.unicode.utf8ValidateSlice(token)) return false;
    for (token) |byte| if (byte <= ' ' or byte == 0x7f) return false;
    return true;
}

/// One credential is selected from the HTTP transport and the frame. Conflicting
/// values fail the call before the identity provider can authorize either value.
pub fn select(transport: ?[]const u8, headers: []const wire.Header) error{Unauthorized}!?[]const u8 {
    var chosen = transport;
    for (headers) |pair| {
        if (!std.ascii.eqlIgnoreCase(pair[0], "authorization")) continue;
        if (chosen) |existing| {
            if (!std.mem.eql(u8, existing, pair[1])) return error.Unauthorized;
        }
        chosen = pair[1];
    }
    return chosen;
}

test "control accepts bearer whitespace and rejects ambiguous credentials" {
    try std.testing.expectEqualStrings("fixture", bearerCredential("bEArER \tfixture").?);
    try std.testing.expect(bearerCredential("Bearer fixture ") == null);
    try std.testing.expect(bearerCredential("Bearer fixture\n") == null);
    try std.testing.expect(bearerCredential("Bearerfixture") == null);
    try std.testing.expectEqualStrings("Bearer fixture", (try select("Bearer fixture", &.{.{ "Authorization", "Bearer fixture" }})).?);
    try std.testing.expectError(error.Unauthorized, select("Bearer fixture", &.{.{ "authorization", "Bearer other" }}));
}
