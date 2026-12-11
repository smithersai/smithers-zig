//! GitHub configuration and push source admission.
const std = @import("std");
const core = @import("core.zig");
const http = @import("credential_http.zig");

const Text = core.Text;
const Json = core.Json;
const Allocator = core.Allocator;
const Error = core.IntegrationError;

pub const default_api_base_url = "https://api.github.com";
pub const default_request_timeout_ms = 30_000;

pub const Options = struct {
    token: ?Text = null,
    api_base_url: ?Text = null,
    request_timeout_ms: ?u64 = null,
};

pub const Environment = struct {
    context: ?*anyopaque,
    /// Configuration strings borrow a trusted caller-owned environment.
    get: *const fn (?*anyopaque, Text) ?Text,
};

pub const Resolved = struct {
    allocator: Allocator,
    token: ?http.Secret,
    api_base_url: Text,
    request_timeout_ms: u64,

    pub fn deinit(config: *Resolved) void {
        if (config.token) |*token| token.deinit(config.allocator);
        config.allocator.free(config.api_base_url);
        config.* = undefined;
    }
};

pub fn resolve(allocator: Allocator, options: Options, environment: Environment) Error!Resolved {
    const duration = options.request_timeout_ms orelse default_request_timeout_ms;
    if (duration == 0) return error.InvalidConfig;
    const origin = nonEmpty(options.api_base_url) orelse
        nonEmpty(environment.get(environment.context, "SMITHERS_GITHUB_API_BASE_URL")) orelse default_api_base_url;
    const api = try http.endpoint(origin);
    const token = if (options.token) |value|
        nonEmpty(value)
    else
        nonEmpty(environment.get(environment.context, "SMITHERS_GITHUB_TOKEN")) orelse
            nonEmpty(environment.get(environment.context, "GITHUB_TOKEN"));
    const uri = try allocator.dupe(u8, api);
    errdefer allocator.free(uri);
    return .{
        .allocator = allocator,
        .token = if (token) |value| .{ .bytes = try allocator.dupe(u8, value) } else null,
        .api_base_url = uri,
        .request_timeout_ms = duration,
    };
}

fn nonEmpty(value: ?Text) ?Text {
    const text = core.trim(value orelse return null);
    return if (text.len == 0) null else text;
}

const zero = "0000000000000000000000000000000000000000";

pub const PushSource = union(enum) {
    deleted: Text,
    commit: struct {
        ref: Text,
        branch: ?Text,
        tag: ?Text,
        before: Text,
        after: Text,
    },
};

pub const PushRefusal = enum { malformed, deleted_identity, no_candidate };
pub const PushResult = union(enum) { accepted: PushSource, refused: PushRefusal };

pub fn pushSource(payload: Json) PushResult {
    const before = core.readString(payload, "before") orelse return .{ .refused = .malformed };
    const after = core.readString(payload, "after") orelse return .{ .refused = .malformed };
    const ref = core.readString(payload, "ref") orelse return .{ .refused = .malformed };
    if (!isCommit(before) or !isCommit(after)) return .{ .refused = .malformed };

    const heads = "refs/heads/";
    const tags = "refs/tags/";
    const branch = std.mem.startsWith(u8, ref, heads);
    if (!branch and !std.mem.startsWith(u8, ref, tags)) return .{ .refused = .malformed };
    const short = ref[(if (branch) heads.len else tags.len)..];
    if (short.len == 0 or !core.validText(short)) return .{ .refused = .malformed };
    var it = (std.unicode.Utf8View.initUnchecked(short)).iterator();
    while (it.nextCodepoint()) |point| if (core.isWhitespace(point)) return .{ .refused = .malformed };

    const empty_before = std.mem.eql(u8, before, zero);
    const empty_after = std.mem.eql(u8, after, zero);
    if (core.active(payload, "deleted")) {
        if (!empty_after or empty_before) return .{ .refused = .deleted_identity };
        return .{ .accepted = .{ .deleted = ref } };
    }
    if (empty_after or (empty_before and !core.active(payload, "created"))) return .{ .refused = .no_candidate };
    return .{ .accepted = .{ .commit = .{
        .ref = ref,
        .branch = if (branch) short else null,
        .tag = if (branch) null else short,
        .before = before,
        .after = after,
    } } };
}

fn isCommit(text: Text) bool {
    if (text.len != 40) return false;
    for (text) |character| switch (character) {
        '0'...'9', 'a'...'f' => {},
        else => return false,
    };
    return true;
}
