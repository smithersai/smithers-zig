//! Pure admission. No vault, transport, or audit is reachable from here.
const std = @import("std");
const binding = @import("binding.zig");
const headers = @import("egress_headers.zig");
const placeholder = @import("placeholder.zig");
const types = @import("egress_types.zig");

pub const Allowed = struct { target: types.Target, used: []const usize };
pub const Denied = struct { host: []const u8, code: types.Refusal, secrets: []const []const u8 };

pub const Decision = struct {
    arena: std.heap.ArenaAllocator,
    value: union(enum) { allowed: Allowed, denied: Denied },

    pub fn deinit(decision: *Decision) void {
        decision.arena.deinit();
        decision.* = undefined;
    }
};

const Carried = struct {
    count: usize,
    used: []const usize,
    names: []const []const u8,
    unknown: bool,
    embedded: bool,
    invalid_headers: bool,
};

pub fn decide(allocator: std.mem.Allocator, request: types.Request, policy: types.Policy) !Decision {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    errdefer arena.deinit();
    const scratch = arena.allocator();
    const carried = try scanHeaders(allocator, scratch, request, policy);
    const parsed = try parseTarget(scratch, request.url);
    const denial = refusal(parsed, carried, request.method, policy);
    return .{ .arena = arena, .value = if (denial) |code|
        .{ .denied = .{ .host = parsed.target.host, .code = code, .secrets = carried.names } }
    else
        .{ .allowed = .{ .target = parsed.target, .used = carried.used } } };
}

fn scanHeaders(
    allocator: std.mem.Allocator,
    scratch: std.mem.Allocator,
    request: types.Request,
    policy: types.Policy,
) !Carried {
    var seen: std.StringHashMapUnmanaged(void) = .empty;
    var known: std.AutoHashMapUnmanaged(usize, void) = .empty;
    var used: std.ArrayList(usize) = .empty;
    var names: std.ArrayList([]const u8) = .empty;
    var unknown = false;
    var embedded = false;
    var invalid = !headers.validName(request.method);
    for (request.headers) |header| {
        if (!headers.validName(header.name) or !headers.validValue(header.value)) invalid = true;
        if (!headers.forwarded(request.headers, header.name)) continue;
        const decoded = try headers.basic(allocator, header);
        defer if (decoded) |body| headers.erase(allocator, body);
        const text = decoded orelse header.value;
        embedded = embedded or headers.embedded(text);
        var tokens = placeholder.find(text);
        while (tokens.next()) |token| {
            if (seen.count() <= types.maximum_placeholders and !seen.contains(token.bytes)) {
                try seen.put(scratch, try scratch.dupe(u8, token.bytes), {});
            }
            const index = findSecret(policy, token.bytes) orelse {
                unknown = true;
                continue;
            };
            const found = try known.getOrPut(scratch, index);
            if (!found.found_existing) {
                try used.append(scratch, index);
                try names.append(scratch, policy.secrets[index].name);
            }
        }
    }
    return .{
        .count = seen.count(),
        .used = used.items,
        .names = names.items,
        .unknown = unknown,
        .embedded = embedded,
        .invalid_headers = invalid,
    };
}

fn findSecret(policy: types.Policy, token: []const u8) ?usize {
    var remaining = policy.secrets.len;
    while (remaining > 0) {
        remaining -= 1;
        if (std.mem.eql(u8, policy.secrets[remaining].placeholder, token)) return remaining;
    }
    return null;
}

const ParsedTarget = struct {
    target: types.Target = .{ .scheme = .http, .host = "", .port = 0, .path_and_query = "" },
    invalid: bool = true,
};

fn parseTarget(allocator: std.mem.Allocator, input: []const u8) !ParsedTarget {
    for (input) |c| if (c <= 0x20 or c == 0x7f or c == '\\') return .{};
    const separator = std.mem.indexOf(u8, input, "://") orelse return .{};
    const scheme = input[0..separator];
    const secure = std.ascii.eqlIgnoreCase(scheme, "https");
    if (!secure and !std.ascii.eqlIgnoreCase(scheme, "http")) return .{};
    const uri = std.Uri.parse(input) catch return .{};
    const component = uri.host orelse return .{};
    const host = switch (component) {
        inline else => |text| text,
    };
    if (host.len == 0) return .{};
    for (host) |c| {
        if (!std.ascii.isAlphanumeric(c) and std.mem.indexOfScalar(u8, ".-[]:", c) == null) return .{};
    }
    const address = try allocator.dupe(u8, host);
    for (address) |*c| c.* = std.ascii.toLower(c.*);
    const last = if (std.mem.lastIndexOfScalar(u8, address, '.')) |dot| address[dot + 1 ..] else address;
    const numeric_alias = hasHexAddressSuffix(last);
    const after_scheme = input[(separator + 3)..];
    const authority_end = std.mem.indexOfAny(u8, after_scheme, "/?#") orelse after_scheme.len;
    const authority = after_scheme[0..authority_end];
    const suffix = after_scheme[authority_end..];
    const fragment = std.mem.indexOfScalar(u8, suffix, '#') orelse suffix.len;
    var path = suffix[0..fragment];
    if (path.len == 0 or path[0] == '?') path = try std.fmt.allocPrint(allocator, "/{s}", .{path});
    return .{
        .target = .{
            .scheme = if (secure) .https else .http,
            .host = address,
            .port = uri.port orelse if (secure) @as(u16, 443) else 80,
            .path_and_query = path,
        },
        .invalid = numeric_alias or uri.user != null or uri.password != null or
            std.mem.indexOfScalar(u8, authority, '@') != null,
    };
}

fn hasHexAddressSuffix(label: []const u8) bool {
    // A WHATWG URL treats a numeric final label as a possible IPv4
    // address, even when written in noncanonical dotted hexadecimal.
    if (!std.mem.startsWith(u8, label, "0x")) return false;
    for (label[2..]) |byte| if (!std.ascii.isHex(byte)) return false;
    return true;
}

fn refusal(parsed: ParsedTarget, carried: Carried, method: []const u8, policy: types.Policy) ?types.Refusal {
    const target = parsed.target;
    if (parsed.invalid) return .invalid_url;
    if (carried.invalid_headers) return .invalid_headers;
    const default_port: u16 = if (target.scheme == .https) 443 else 80;
    if (target.port != default_port) return .port_not_allowed;
    var allowed = contains(policy.allow, target.host);
    if (!allowed) for (policy.secrets) |secret| {
        if (binding.isHost(target.host) and contains(secret.hosts, target.host)) {
            allowed = true;
            break;
        }
    };
    if (!allowed) return .host_not_allowed;
    if (carried.count > types.maximum_placeholders) return .too_many_placeholders;
    if (carried.unknown) return .unknown_placeholder;
    for (carried.used) |index| {
        const secret = policy.secrets[index];
        if (!binding.isHost(target.host) or !contains(secret.hosts, target.host)) return .secret_not_allowed;
        if (secret.methods) |methods| if (!contains(methods, method)) return .secret_not_allowed;
    }
    if (carried.used.len != 0 and target.scheme != .https) return .insecure_scheme;
    if (carried.used.len != 0 and carried.embedded) return .embedded_placeholder;
    return null;
}

fn contains(values: []const []const u8, needle: []const u8) bool {
    for (values) |value| if (std.mem.eql(u8, value, needle)) return true;
    return false;
}
