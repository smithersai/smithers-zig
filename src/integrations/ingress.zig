//! Webhook admission authenticates exact bytes before parsing and decoding.
const std = @import("std");
const bounded_json = @import("../bounded_json.zig");
const crypto = @import("../crypto.zig");
const core = @import("core.zig");
const http = @import("credential_http.zig");
const signature = @import("signature.zig");

const Allocator = core.Allocator;
const Text = core.Text;
const Json = core.Json;
const Error = core.IntegrationError;

pub const Raw = struct {
    headers: []const http.Header,
    body: Text,
    received_at_ms: i64,
};

pub const Decoded = struct {
    source: Text,
    event_name: Text,
    correlation_id: ?Text,
    payload: Json,
};

pub const Decoder = struct {
    context: ?*anyopaque,
    decode: *const fn (?*anyopaque, Allocator, Raw, Json) Error!Decoded,
};

pub const Options = struct {
    credential_ref: Text,
    signature_header: Text,
    required_prefix: ?Text = null,
    max_body_bytes: usize = 4 * 1024 * 1024,
};

pub const Accepted = struct {
    arena: *std.heap.ArenaAllocator,
    payload: bounded_json.Result,
    event: core.ExternalEvent,

    pub fn deinit(accepted: *Accepted) void {
        accepted.payload.deinit();
        core.release(accepted.arena);
        accepted.* = undefined;
    }
};

pub fn admit(
    allocator: Allocator,
    io: std.Io,
    digest: crypto.Digest,
    credentials: http.Credentials,
    decoder: Decoder,
    options: Options,
    raw: Raw,
) Error!Accepted {
    if (options.max_body_bytes == 0 or options.credential_ref.len == 0 or options.signature_header.len == 0)
        return error.InvalidConfig;
    if (raw.body.len > options.max_body_bytes) return error.DecodeFailed;

    try authenticate(allocator, io, credentials, options, raw);

    const arena = try core.own(allocator);
    errdefer core.release(arena);
    const out = arena.allocator();
    var temporary = std.heap.ArenaAllocator.init(allocator);
    defer temporary.deinit();
    const scratch = temporary.allocator();
    const parsed = std.json.parseFromSliceLeaky(Json, scratch, raw.body, .{
        .duplicate_field_behavior = .use_last,
        .max_value_len = options.max_body_bytes,
    }) catch |failure| switch (failure) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.DecodeFailed,
    };
    const output = try decoder.decode(decoder.context, scratch, raw, parsed);
    var payload = try bounded_json.admit(allocator, output.payload, .{
        .max_bytes = options.max_body_bytes,
        .max_depth = 128,
        .max_members = 32_768,
        .max_total_members = 65_536,
        .max_nodes = 65_536,
    }, .{});
    errdefer payload.deinit();
    if (payload != .ok) return error.DecodeFailed;
    const event: core.ExternalEvent = .{
        .source = try out.dupe(u8, output.source),
        .event_name = try out.dupe(u8, output.event_name),
        .correlation_id = if (output.correlation_id) |id| try out.dupe(u8, id) else null,
        .payload = payload.ok.value,
        .dedupe_key = try signature.signedBodyKey(out, digest, raw.body),
        .received_at_ms = raw.received_at_ms,
    };
    try event.validate();
    return .{ .arena = arena, .payload = payload, .event = event };
}

fn authenticate(allocator: Allocator, io: std.Io, credentials: http.Credentials, options: Options, raw: Raw) Error!void {
    var header: ?Text = null;
    for (raw.headers) |candidate| {
        if (!std.ascii.eqlIgnoreCase(candidate.name, options.signature_header)) continue;
        if (header != null) return error.InvalidSignature;
        header = candidate.value;
    }
    const presented = header orelse return error.InvalidSignature;
    const loaded = credentials.load(credentials.context, allocator, io, options.credential_ref) catch |failure|
        switch (failure) {
            error.OutOfMemory => return error.OutOfMemory,
            error.Canceled => return error.Canceled,
            else => return error.InvalidSignature,
        };
    var secret = loaded orelse return error.InvalidSignature;
    defer secret.deinit(allocator);
    if (!signature.verify(.{
        .payload = raw.body,
        .secret = secret.bytes,
        .signature = presented,
        .prefix = options.required_prefix,
    })) return error.InvalidSignature;
}
