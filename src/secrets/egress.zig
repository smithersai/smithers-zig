//! Reveals scoped placeholders only into authorized HTTP headers.
const std = @import("std");
const binding = @import("binding.zig");
const headers = @import("egress_headers.zig");
const policy_impl = @import("egress_policy.zig");
const response = @import("egress_response.zig");
const types = @import("egress_types.zig");
const placeholder = @import("placeholder.zig");
const scrub = @import("scrub.zig");
const sensitive = @import("sensitive.zig");

pub const Secret = types.Secret;
pub const Policy = types.Policy;
pub const Decision = policy_impl.Decision;
pub const Allowed = policy_impl.Allowed;
pub const Denied = policy_impl.Denied;
pub const Refusal = types.Refusal;
pub const Refused = types.Refused;
pub const Unavailable = types.Unavailable;
pub const Broken = types.Broken;
pub const Vault = types.Vault;
pub const Audit = types.Audit;
pub const Entry = types.Entry;
pub const Header = types.Header;
pub const Reader = types.Reader;
pub const Upload = types.Upload;
pub const Request = types.Request;
pub const Outgoing = types.Outgoing;
pub const Target = types.Target;
pub const Response = types.Response;
pub const Transport = types.Transport;
pub const DecodesContent = types.DecodesContent;
pub const Outcome = types.Outcome;
pub const Telemetry = types.Telemetry;
pub const Clock = types.Clock;
pub const Services = types.Services;
pub const Answer = response.Answer;
pub const decide = policy_impl.decide;
pub const maximum_placeholders = types.maximum_placeholders;
pub const maximum_header_bytes = types.maximum_header_bytes;
pub const requests_metric = "secret_egress_requests";

pub const Result = union(enum) {
    answer: Answer,
    refused: Refused,
    unavailable: Unavailable,

    pub fn status(result: *const Result) u16 {
        return switch (result.*) {
            .answer => |answer| answer.status,
            .refused => |refused| refused.code.status(),
            .unavailable => |failure| failure.status(),
        };
    }

    pub fn deinit(result: *Result, io: std.Io) void {
        if (result.* == .answer) result.answer.deinit(io);
        result.* = undefined;
    }
};

pub const ExecuteError = std.mem.Allocator.Error || error{Canceled};

pub fn execute(
    allocator: std.mem.Allocator,
    io: std.Io,
    services: Services,
    request: Request,
    policy: Policy,
) ExecuteError!Result {
    const start = services.clock.millis(services.clock.context, io);
    var decision = try decide(allocator, request, policy);
    defer decision.deinit();
    var completion: response.Completion = .{
        .clock = services.clock,
        .observer = services.telemetry,
        .host = switch (decision.value) {
            .allowed => |allowed| allowed.target.host,
            .denied => |denied| denied.host,
        },
        .method = request.method,
        .started = start,
    };
    const allowed = switch (decision.value) {
        .denied => |denied| return refuse(io, services.audit, completion, denied.code, denied.secrets),
        .allowed => |allowed| allowed,
    };
    completion.secrets = allowed.used.len;
    return executeAllowed(allocator, io, services, request, policy, allowed, completion);
}

fn executeAllowed(
    allocator: std.mem.Allocator,
    io: std.Io,
    services: Services,
    request: Request,
    policy: Policy,
    allowed: Allowed,
    completion: response.Completion,
) ExecuteError!Result {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    var sensitive_bytes: sensitive.Buffers = .init(allocator);
    defer sensitive_bytes.deinit();
    const names = try scratch.alloc([]const u8, allowed.used.len);
    for (allowed.used, names) |index, *name| name.* = policy.secrets[index].name;
    const targets = targetsFor(scratch, io, services.vault, policy, &sensitive_bytes) catch |err| switch (err) {
        error.SecretUnavailable => return unavailable(io, completion, .secret),
        error.ValueInvalid => return unavailable(io, completion, .value),
        error.OutOfMemory => return error.OutOfMemory,
        error.Canceled => return error.Canceled,
    };
    var scrubber = scrub.Scrubber.init(allocator, targets) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.MalformedText => return unavailable(io, completion, .value),
    };
    var scrubber_moved = false;
    defer if (!scrubber_moved) scrubber.deinit();
    const prepared = makeHeaders(allocator, scratch, request.headers, targets, allowed.used, &sensitive_bytes);
    const outgoing = prepared catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.HeadersTooLarge => return refuse(io, services.audit, completion, .headers_too_large, names),
    };
    services.audit.record(services.audit.context, io, .{
        .host = completion.host,
        .method = completion.method,
        .outcome = .forwarded,
        .secrets = names,
    }) catch |err| switch (err) {
        error.AuditUnavailable => return unavailable(io, completion, .audit),
        error.Canceled => return error.Canceled,
    };
    const incoming = services.transport.send_manual(services.transport.context, io, .{
        .target = allowed.target,
        .method = request.method,
        .headers = outgoing,
        .body = request.body,
    }) catch |err| switch (err) {
        error.TransportFailed => return unavailable(io, completion, .upstream),
        error.Canceled => return error.Canceled,
    };
    errdefer incoming.release(incoming.context, io);
    const answer = try response.build(allocator, io, incoming, &scrubber, services.decodes_content, completion);
    scrubber_moved = true;
    return .{ .answer = answer };
}

fn targetsFor(
    scratch: std.mem.Allocator,
    io: std.Io,
    vault: Vault,
    policy: Policy,
    sensitive_bytes: *sensitive.Buffers,
) (types.VaultError || std.mem.Allocator.Error || error{ValueInvalid})![]scrub.Target {
    const targets = try scratch.alloc(scrub.Target, policy.secrets.len);
    for (policy.secrets, targets) |secret, *target| {
        const revealed = try vault.reveal(vault.context, io, secret.name);
        if (binding.checkValue(revealed) != null) return error.ValueInvalid;
        const copy = try sensitive_bytes.dupe(revealed.reveal());
        target.* = .{ .value = .init(copy), .replacement = secret.placeholder };
    }
    return targets;
}

fn refuse(io: std.Io, audit: Audit, completion: response.Completion, code: Refusal, names: []const []const u8) !Result {
    var observed = completion;
    observed.secrets = names.len;
    audit.record(audit.context, io, .{
        .host = completion.host,
        .method = completion.method,
        .outcome = .{ .refused = code },
        .secrets = names,
    }) catch |err| switch (err) {
        error.AuditUnavailable => observed.failure = .audit_unavailable,
        error.Canceled => return error.Canceled,
    };
    observed.settle(io, .{ .refused = code }, code.status());
    return .{ .refused = .{ .code = code } };
}

fn unavailable(io: std.Io, completion: response.Completion, code: Unavailable.Code) Result {
    const failure: Unavailable = .{ .code = code };
    var observed = completion;
    observed.failure = switch (code) {
        .secret => .secret_unavailable,
        .value => .value_invalid,
        .audit => .audit_unavailable,
        .upstream => .transport_failed,
    };
    observed.settle(io, .{ .unavailable = code }, failure.status());
    return .{ .unavailable = failure };
}

/// Sandbox-facing entry point. A host server can stream `.answer`, or use
/// `status` and `failureBody` for the typed boundary refusals.
pub fn forward(
    allocator: std.mem.Allocator,
    io: std.Io,
    services: Services,
    request: Request,
    policy: Policy,
) ExecuteError!Result {
    var outgoing = request;
    if (std.mem.eql(u8, request.method, "GET") or std.mem.eql(u8, request.method, "HEAD")) outgoing.body = .none;
    return execute(allocator, io, services, outgoing, policy);
}

pub fn failureBody(result: *const Result) ?[]const u8 {
    return switch (result.*) {
        .answer => null,
        .refused => |denial| @tagName(denial.code),
        .unavailable => |failure| @tagName(failure.code),
    };
}

fn makeHeaders(
    allocator: std.mem.Allocator,
    scratch: std.mem.Allocator,
    incoming: []const Header,
    targets: []const scrub.Target,
    used: []const usize,
    storage: *sensitive.Buffers,
) (std.mem.Allocator.Error || error{HeadersTooLarge})![]const Header {
    var selected: std.ArrayList(Header) = .empty;
    if (targets.len != 0) try selected.append(scratch, .{ .name = "accept-encoding", .value = "identity" });
    const buffer = try storage.alloc(maximum_header_bytes);
    const basic_buffer = try storage.alloc(maximum_header_bytes);
    var writer: std.Io.Writer = .fixed(buffer);
    var overhead: usize = if (targets.len != 0) "accept-encoding".len + "identity".len + 4 else 0;
    for (incoming, 0..) |header, i| {
        if (!headers.forwarded(incoming, header.name) or shadowed(incoming[i + 1 ..], header.name)) continue;
        if (targets.len != 0 and blocksScrub(header.name)) continue;
        overhead = overhead +| header.name.len +| 4;
        if (overhead > maximum_header_bytes) return error.HeadersTooLarge;
        const name = try scratch.dupe(u8, header.name);
        for (name) |*byte| byte.* = std.ascii.toLower(byte.*);
        const start = writer.buffered().len;
        try renderValue(allocator, &writer, basic_buffer, header, targets, used);
        const written = writer.buffered();
        if (written.len > maximum_header_bytes - overhead) return error.HeadersTooLarge;
        try selected.append(scratch, .{ .name = name, .value = written[start..] });
    }
    return selected.items;
}

fn renderValue(
    allocator: std.mem.Allocator,
    writer: *std.Io.Writer,
    basic_buffer: []u8,
    header: Header,
    targets: []const scrub.Target,
    used: []const usize,
) (std.mem.Allocator.Error || error{HeadersTooLarge})!void {
    if (try headers.basic(allocator, header)) |decoded| {
        defer headers.erase(allocator, decoded);
        var plain: std.Io.Writer = .fixed(basic_buffer);
        substitute(&plain, decoded, targets, used) catch return error.HeadersTooLarge;
        writer.writeAll("Basic ") catch return error.HeadersTooLarge;
        std.base64.standard.Encoder.encodeWriter(writer, plain.buffered()) catch return error.HeadersTooLarge;
    } else {
        substitute(writer, header.value, targets, used) catch return error.HeadersTooLarge;
    }
}

fn substitute(
    writer: *std.Io.Writer,
    text: []const u8,
    targets: []const scrub.Target,
    used: []const usize,
) std.Io.Writer.Error!void {
    var start: usize = 0;
    var tokens = placeholder.find(text);
    while (tokens.next()) |token| {
        try writer.writeAll(text[start..token.index]);
        for (used) |index| {
            if (!std.mem.eql(u8, targets[index].replacement, token.bytes)) continue;
            try writer.writeAll(targets[index].value.reveal());
            break;
        } else try writer.writeAll(token.bytes);
        start = token.index + token.bytes.len;
    }
    try writer.writeAll(text[start..]);
}

fn shadowed(later: []const Header, name: []const u8) bool {
    for (later) |header| if (std.ascii.eqlIgnoreCase(header.name, name)) return true;
    return false;
}

fn blocksScrub(name: []const u8) bool {
    for ([_][]const u8{ "accept-encoding", "range", "if-range" }) |header| {
        if (std.ascii.eqlIgnoreCase(header, name)) return true;
    }
    return false;
}

test {
    _ = @import("egress_test.zig");
}
