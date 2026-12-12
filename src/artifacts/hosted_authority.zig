//! Hosted cache authority from trusted digest, namespace, and rate-limit bindings.
const std = @import("std");
const crypto = @import("../crypto.zig");
const admission = @import("../build_infra/admission.zig");
const policy = @import("../build_infra/policy.zig");
const contract = @import("store.zig");
const http = @import("http_server.zig");
const remote = @import("remote.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Error = contract.ArtifactStoreError;
const max_scope_bytes = 1024;
const max_header_count = 128;
const max_header_name_bytes = 256;
const max_header_value_bytes = 16 * 1024;

pub const ConfigError = Allocator.Error || policy.ConfigError || error{ InvalidNamespace, InvalidBudgetScope };

/// These options come from a trusted cache mount, never from a request header.
pub const Config = struct {
    namespace: []const u8,
    read_token_hash: []const u8,
    write_token_hash: []const u8,
    read_namespace_prefix: []const u8 = "",
    budget: ?Budget = null,
};

pub const RateLimit = struct {
    context: ?*anyopaque,
    limit: *const fn (?*anyopaque, Io, Io.Timeout, []const u8) Error!bool,
};

pub const Budget = struct {
    scope: []const u8,
    requests: RateLimit,
    find_missing: RateLimit,
};

pub const Authority = struct {
    arena: std.heap.ArenaAllocator,
    digest: crypto.Digest,
    verifiers: policy.Verifiers,
    namespace: []const u8,
    read_namespace_prefix: []const u8,
    rate: ?Budget,

    /// The cache mount and budget scope are immutable snapshots of trusted metadata.
    /// The digest and RateLimit callback contexts borrow the owner lifetime.
    pub fn init(allocator: Allocator, digest: crypto.Digest, config: Config) ConfigError!Authority {
        const verifiers = try policy.Verifiers.fromHex(config.read_token_hash, config.write_token_hash);
        if (!validScope(config.namespace) or !validPrefix(config.read_namespace_prefix)) return error.InvalidNamespace;
        var arena = std.heap.ArenaAllocator.init(allocator);
        errdefer arena.deinit();
        const owned = arena.allocator();
        const namespace = try owned.dupe(u8, config.namespace);
        const prefix = try owned.dupe(u8, config.read_namespace_prefix);
        var rate = config.budget;
        if (rate) |*limits| {
            if (!validScope(limits.scope)) return error.InvalidBudgetScope;
            limits.scope = try owned.dupe(u8, limits.scope);
        }
        return .{
            .arena = arena,
            .digest = digest,
            .verifiers = verifiers,
            .namespace = namespace,
            .read_namespace_prefix = prefix,
            .rate = rate,
        };
    }

    /// End after every server and in-flight request borrowing the authority.
    pub fn deinit(authority: *Authority) void {
        authority.arena.deinit();
        authority.* = undefined;
    }

    pub fn service(authority: *Authority) http.Authority {
        return .{ .context = authority, .authorize_headers = authorize };
    }

    pub fn budget(authority: *Authority) ?http.Budget {
        if (authority.rate == null) return null;
        return .{ .context = authority, .charge = charge };
    }

    fn authorize(context: ?*anyopaque, io: Io, timeout: Io.Timeout, namespace: []const u8, method: std.http.Method, headers: []const remote.Header) Error!http.Admission {
        const authority: *const Authority = @ptrCast(@alignCast(context orelse return error.InvalidConfiguration));
        try ready(io, timeout);
        if (!std.mem.eql(u8, authority.namespace, namespace)) return .forbidden;

        const bearer = bearerToken(headers);
        const actual = try authority.digest.hash(bearer orelse "");
        // Both fixed-size comparisons contribute to the classification.
        const is_read: u2 = @intFromBool(std.crypto.timing_safe.eql([32]u8, actual, authority.verifiers.read));
        const is_write: u2 = @intFromBool(std.crypto.timing_safe.eql([32]u8, actual, authority.verifiers.write));
        const matches = is_read | (is_write << 1);
        std.mem.doNotOptimizeAway(matches);
        try ready(io, timeout);
        if (bearer == null) return .unauthenticated;
        return switch (matches) {
            1 => if (method == .PUT or method == .DELETE)
                .forbidden
            else
                .{ .allowed = .{
                    .access = .read,
                    .cas = authority.read_namespace_prefix.len == 0,
                    .action_key_prefix = authority.read_namespace_prefix,
                    .subject = &authority.verifiers.read,
                } },
            2 => .{ .allowed = .{ .access = .write, .subject = &authority.verifiers.write } },
            else => .unauthenticated,
        };
    }

    fn charge(context: ?*anyopaque, io: Io, timeout: Io.Timeout, namespace: []const u8, subject: http.Proof, kind: http.Budget.Kind) Error!bool {
        const authority: *const Authority = @ptrCast(@alignCast(context orelse return error.InvalidConfiguration));
        const budget_config = authority.rate orelse return error.InvalidConfiguration;
        if (!std.mem.eql(u8, authority.namespace, namespace)) return error.InvalidConfiguration;
        const read: http.Proof = &authority.verifiers.read;
        const write: http.Proof = &authority.verifiers.write;
        const hash = if (subject == read)
            authority.verifiers.read
        else if (subject == write)
            authority.verifiers.write
        else
            return error.InvalidConfiguration;
        try ready(io, timeout);
        const key_hash = std.fmt.bytesToHex(hash, .lower);
        var buffer: [max_scope_bytes + 1 + key_hash.len]u8 = undefined;
        const end = budget_config.scope.len + 1 + key_hash.len;
        @memcpy(buffer[0..budget_config.scope.len], budget_config.scope);
        buffer[budget_config.scope.len] = '/';
        buffer[budget_config.scope.len + 1 ..][0..key_hash.len].* = key_hash;
        const limiter = switch (kind) {
            .request => budget_config.requests,
            .find_missing => budget_config.find_missing,
        };
        const allowed = try limiter.limit(limiter.context, io, timeout, buffer[0..end]);
        try ready(io, timeout);
        return allowed;
    }
};

fn ready(io: Io, timeout: Io.Timeout) Error!void {
    try io.checkCancel();
    if (timeout.toDurationFromNow(io)) |remaining| {
        if (remaining.raw.nanoseconds <= 0) return error.TransportFailed;
    }
}

fn validScope(scope: []const u8) bool {
    if (scope.len == 0 or scope.len > max_scope_bytes or !std.unicode.utf8ValidateSlice(scope)) return false;
    for (scope) |byte| if (byte < 0x20 or byte == 0x7f) return false;
    return true;
}

fn validPrefix(prefix: []const u8) bool {
    if (prefix.len == 0) return true;
    if (prefix.len < 2 or prefix.len > admission.max_key_bytes or prefix[prefix.len - 1] != '/') return false;
    for (prefix[0 .. prefix.len - 1]) |byte| {
        if (!std.ascii.isAlphanumeric(byte) and byte != '_' and byte != '-') return false;
    }
    return true;
}

fn bearerToken(headers: []const remote.Header) ?[]const u8 {
    if (headers.len > max_header_count) return null;
    var authorization: ?[]const u8 = null;
    for (headers) |header| {
        if (header.name.len > max_header_name_bytes or header.value.len > max_header_value_bytes) return null;
        if (!std.ascii.eqlIgnoreCase(header.name, "authorization")) continue;
        if (authorization != null) return null;
        authorization = header.value;
    }
    const header = std.mem.trim(u8, authorization orelse return null, " \t");
    if (header.len <= 6 or header[6] != ' ' or !std.ascii.eqlIgnoreCase(header[0..6], "bearer")) return null;
    const token = std.mem.trimStart(u8, header[6..], " ");
    if (token.len == 0 or token.len > policy.max_token_bytes or !std.unicode.utf8ValidateSlice(token)) return null;
    for (token) |byte| if (byte < 0x20 or byte == 0x7f) return null;
    return token;
}
