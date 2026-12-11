//! Injected services and typed failures for the secrets egress boundary.
const std = @import("std");
const binding = @import("binding.zig");

pub const maximum_placeholders = 16;
pub const maximum_header_bytes = 64 * 1024;

pub const Secret = struct {
    name: []const u8,
    placeholder: []const u8,
    hosts: []const []const u8,
    methods: ?[]const []const u8 = null,
};

pub const Policy = struct {
    secrets: []const Secret = &.{},
    allow: []const []const u8 = &.{},
};

pub const Refusal = enum {
    invalid_url,
    invalid_headers,
    port_not_allowed,
    host_not_allowed,
    unknown_placeholder,
    secret_not_allowed,
    insecure_scheme,
    embedded_placeholder,
    too_many_placeholders,
    headers_too_large,

    pub fn status(code: Refusal) u16 {
        return switch (code) {
            .invalid_url, .invalid_headers => 400,
            .headers_too_large => 431,
            else => 403,
        };
    }
};

pub const Refused = struct {
    code: Refusal,
    pub const tag = "@smthrs/secrets/Egress/Refused";
};

pub const Unavailable = struct {
    code: Code,
    pub const tag = "@smthrs/secrets/Egress/Unavailable";
    pub const Code = enum { secret, value, audit, upstream };

    pub fn status(err: Unavailable) u16 {
        return if (err.code == .upstream) 502 else 503;
    }
};

pub const Broken = error{Broken};
pub const VaultError = error{ SecretUnavailable, Canceled };
pub const AuditError = error{ AuditUnavailable, Canceled };
pub const TransportError = error{ TransportFailed, Canceled };

pub const Vault = struct {
    context: ?*anyopaque,
    /// Returned bytes remain valid until the next call on this vault.
    reveal: *const fn (?*anyopaque, std.Io, []const u8) VaultError!binding.Redacted,
};

pub const Entry = struct {
    host: []const u8,
    method: []const u8,
    outcome: union(enum) { forwarded, refused: Refusal },
    secrets: []const []const u8,
};

pub const Audit = struct {
    context: ?*anyopaque,
    record: *const fn (?*anyopaque, std.Io, Entry) AuditError!void,
};

pub const Header = struct { name: []const u8, value: []const u8 };

pub const Reader = struct {
    context: ?*anyopaque,
    /// The result is the number of bytes written, zero at end of input.
    read: *const fn (?*anyopaque, std.Io, []u8) error{ ReadFailed, Canceled }!usize,
};

pub const Upload = union(enum) { none, bytes: []const u8, stream: Reader };

pub const Request = struct {
    method: []const u8,
    url: []const u8,
    headers: []const Header = &.{},
    body: Upload = .none,
};

pub const Target = struct {
    scheme: enum { http, https },
    host: []const u8,
    port: u16,
    path_and_query: []const u8,
};

pub const Outgoing = struct {
    target: Target,
    method: []const u8,
    headers: []const Header,
    body: Upload,
    redirects: enum { manual } = .manual,
    trace_headers: enum { disabled } = .disabled,
};

pub const Response = struct {
    status: u16,
    headers: []const Header = &.{},
    body: ?Reader = null,
    context: ?*anyopaque = null,
    release: *const fn (?*anyopaque, std.Io) void,
};

pub const Transport = struct {
    context: ?*anyopaque,
    /// Connect to the validated target, do not follow redirects or log
    /// substituted headers. Request fields borrow the duration of this call.
    send_manual: *const fn (?*anyopaque, std.Io, Outgoing) TransportError!Response,
};

pub const DecodesContent = struct {
    context: ?*anyopaque,
    decoded: *const fn (?*anyopaque, []const []const u8) bool,

    pub const raw: DecodesContent = .{ .context = null, .decoded = rawContent };
    pub const fetch: DecodesContent = .{ .context = null, .decoded = fetchContent };

    fn rawContent(_: ?*anyopaque, _: []const []const u8) bool {
        return false;
    }

    fn fetchContent(_: ?*anyopaque, codings: []const []const u8) bool {
        if (codings.len != 1) return false;
        for ([_][]const u8{ "gzip", "deflate", "br" }) |coding| {
            if (std.ascii.eqlIgnoreCase(codings[0], coding)) return true;
        }
        return false;
    }
};

pub const Outcome = union(enum) {
    forwarded,
    cancelled,
    broken,
    refused: Refusal,
    unavailable: Unavailable.Code,
};

pub const Telemetry = struct {
    context: ?*anyopaque,
    observe: *const fn (?*anyopaque, Observation) void,

    pub const Failure = enum { secret_unavailable, value_invalid, audit_unavailable, transport_failed };

    pub const Observation = struct {
        host: []const u8,
        method: []const u8,
        outcome: Outcome,
        status: u16,
        secret_count: usize,
        duration_ms: u64,
        failure: ?Failure,
    };
};

pub const Clock = struct {
    context: ?*anyopaque,
    millis: *const fn (?*anyopaque, std.Io) u64,
};

pub const Services = struct {
    vault: Vault,
    audit: Audit,
    transport: Transport,
    clock: Clock,
    telemetry: ?Telemetry = null,
    decodes_content: DecodesContent = .raw,
};
