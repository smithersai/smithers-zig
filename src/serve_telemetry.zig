//! Explicit collector authority for the native serve command.
const std = @import("std");
const gateway = @import("gateway.zig");
const journal = @import("journal.zig");
const observation = @import("observability.zig");
const secrets = @import("secrets.zig");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const maximum_trust_bytes = 1024 * 1024;
const maximum_header_config = 32 * 1024;

pub const Configuration = struct {
    endpoint: observation.endpoint.Endpoint,
    pin: Io.net.IpAddress,
    ca_file: ?[]const u8,

    /// Smithers' environment configuration uses the same endpoint and header
    /// variables. This transport also needs a numeric pin and explicit HTTPS roots.
    pub fn parse(collector: ?[]const u8, ip: ?[]const u8, ca_file: ?[]const u8) !?Configuration {
        const value = std.mem.trim(u8, collector orelse "", " \t\r\n");
        if (value.len == 0) {
            if (ip != null or ca_file != null) return error.MissingOtlpEndpoint;
            return null;
        }
        const endpoint = try observation.endpoint.Endpoint.decode(value);
        const uri = std.Uri.parse(endpoint.base_url) catch return error.InvalidExporterEndpoint;
        const port = uri.port orelse @as(u16, if (endpoint.secure) 443 else 80);
        if (port == 0) return error.InvalidExporterEndpoint;
        const address = ip orelse return error.MissingOtlpCollectorPin;
        const pin = Io.net.IpAddress.parse(address, port) catch return error.InvalidOtlpCollectorPin;
        if (endpoint.secure) {
            const path = ca_file orelse return error.MissingOtlpCaFile;
            if (!std.fs.path.isAbsolute(path)) return error.InvalidOtlpCaFile;
        } else {
            if (ca_file != null) return error.InvalidOtlpCaFile;
            if (endpoint.loopback and !isLoopback(pin)) return error.InvalidOtlpCollectorPin;
        }
        const component = uri.host orelse return error.InvalidExporterEndpoint;
        const host = switch (component) {
            .raw, .percent_encoded => |value_host| value_host,
        };
        const literal: ?Io.net.IpAddress = if (host[0] == '[')
            Io.net.IpAddress.parseIp6(host[1 .. host.len - 1], port) catch return error.InvalidExporterEndpoint
        else if (Io.net.IpAddress.parseIp4(host, port)) |numeric|
            numeric
        else |_|
            null;
        if (literal) |numeric| if (!numeric.eql(&pin)) return error.InvalidOtlpCollectorPin;
        return .{ .endpoint = endpoint, .pin = pin, .ca_file = ca_file };
    }
};

pub const Session = struct {
    allocator: Allocator,
    io: Io,
    configuration: ?Configuration,
    roots: std.crypto.Certificate.Bundle = .empty,
    trust_lock: Io.RwLock = .init,
    redactor: journal.Redactor = .structural,
    registry: observation.metric.Registry = .{},
    runtime: ?*observation.otlp_runtime.Runtime = null,

    /// Initialize at the final address since the runtime borrows its services.
    pub fn init(session: *Session, allocator: Allocator, io: Io, configuration: ?Configuration, header_config: ?[]const u8, version: []const u8) !void {
        session.* = .{ .allocator = allocator, .io = io, .configuration = configuration };
        const config = configuration orelse return;
        const raw = header_config orelse "";
        if (raw.len > maximum_header_config) return error.InvalidOtlpOptions;
        var headers = try observation.otlp.parseHeaders(allocator, raw);
        defer headers.deinit();
        errdefer session.roots.deinit(allocator);
        if (config.ca_file) |path| try session.loadRoots(path);
        const resource = try observation.resource.Resource.make(allocator, .{ .service_name = "smthrs", .service_version = version });
        defer resource.deinit(allocator);
        session.runtime = try observation.otlp_runtime.Runtime.start(allocator, io, .{
            .exporter = .{
                .base_url = config.endpoint.base_url,
                .headers = headers.values,
                .reporter = .{ .context = session, .warn = reportLoss },
            },
        }, resource, .{
            .authority = .{ .context = session, .pin = pinCollector },
            .trust = if (config.ca_file != null) .{ .bundle = &session.roots, .lock = &session.trust_lock } else null,
            .clock = .standard,
            .privacy = observation.exporterPrivacy(&session.redactor),
            .registry = &session.registry,
        });
    }

    pub fn tracing(session: *Session) ?gateway.http.Tracing {
        const runtime = session.runtime orelse return null;
        return .{ .tracer = runtime.tracer(.standard, .standard, .{}) };
    }

    pub fn deinit(session: *Session) void {
        if (session.runtime) |runtime| {
            const protection = session.io.swapCancelProtection(.blocked);
            defer _ = session.io.swapCancelProtection(protection);
            defer runtime.deinit();
            if (runtime.shutdown()) |disposition| {
                if (disposition != .drained) std.log.warn("gateway OTLP shutdown {t}", .{disposition});
            } else |err| std.log.warn("gateway OTLP shutdown {t}", .{err});
        }
        session.roots.deinit(session.allocator);
        session.* = undefined;
    }

    fn loadRoots(session: *Session, path: []const u8) !void {
        const io = session.io;
        const file = try Io.Dir.openFileAbsolute(io, path, .{ .allow_directory = false });
        defer file.close(io);
        var reader = file.reader(io, &.{});
        const size = try reader.getSize();
        if (size == 0 or size > maximum_trust_bytes) return error.InvalidOtlpCaFile;
        try session.roots.addCertsFromFile(session.allocator, &reader, Io.Clock.real.now(io).toSeconds());
        if (session.roots.map.count() == 0) return error.InvalidOtlpCaFile;
    }
};

const Pin = @typeInfo(@FieldType(observation.otlp_runtime.Authority, "pin")).pointer.child;
const PinResult = @typeInfo(Pin).@"fn".return_type.?;

fn pinCollector(context: ?*anyopaque, io: Io, redacted: secrets.binding.Redacted, method: observation.otlp_runtime.AuthorityMethod, _: Io.Clock.Timestamp) PinResult {
    try io.checkCancel();
    const session: *const Session = @ptrCast(@alignCast(context orelse return null));
    const configuration = session.configuration orelse return null;
    const url = redacted.reveal();
    const base = configuration.endpoint.base_url;
    if (method != .post or !std.mem.startsWith(u8, url, base)) return null;
    const suffix = url[base.len..];
    inline for (std.enums.values(observation.Signal)) |signal| {
        if (std.mem.eql(u8, suffix, "/v1/" ++ @tagName(signal))) return configuration.pin;
    }
    return null;
}

fn reportLoss(_: *anyopaque, diagnostic: observation.otlp.Diagnostic) void {
    std.log.warn("{s} {t} bytes={d} limit={d} dropped={d} status={?d}", .{
        observation.otlp.Diagnostic.code, diagnostic.reason,  diagnostic.request_bytes,
        diagnostic.byte_limit,            diagnostic.dropped, diagnostic.status,
    });
}

fn isLoopback(address: Io.net.IpAddress) bool {
    return switch (address) {
        .ip4 => |ip| ip.bytes[0] == 127,
        .ip6 => |ip| std.mem.allEqual(u8, ip.bytes[0..15], 0) and ip.bytes[15] == 1,
    };
}

test "native serve telemetry admission uses the environment endpoint and an explicit pin" {
    const testing = std.testing;
    try testing.expectEqual(@as(?Configuration, null), try Configuration.parse(" \t ", null, null));
    try testing.expectError(error.MissingOtlpEndpoint, Configuration.parse(null, "127.0.0.1", null));
    try testing.expectError(error.MissingOtlpCollectorPin, Configuration.parse("http://localhost", null, null));
    try testing.expectError(error.InvalidOtlpCollectorPin, Configuration.parse("http://localhost", "fixture.invalid", null));
    try testing.expectError(error.InvalidOtlpCollectorPin, Configuration.parse("http://localhost", "192.0.2.24", null));
    try testing.expectError(error.InvalidOtlpCollectorPin, Configuration.parse("http://127.0.0.1", "127.0.0.2", null));
    try testing.expectError(error.InvalidOtlpCaFile, Configuration.parse("http://127.0.0.1", "127.0.0.1", "/tmp/fixture-ca.pem"));
    try testing.expectError(error.MissingOtlpCaFile, Configuration.parse("https://collector.invalid", "192.0.2.24", null));
    try testing.expectError(error.InvalidOtlpCaFile, Configuration.parse("https://collector.invalid", "192.0.2.24", "fixture-ca.pem"));
    try testing.expectError(error.InvalidExporterEndpoint, Configuration.parse("https://user@collector.invalid", "192.0.2.24", "/tmp/fixture-ca.pem"));
    const collector = (try Configuration.parse(" http://[::1]:4318/path/ ", "::1", null)).?;
    try testing.expectEqualStrings("http://[::1]:4318/path", collector.endpoint.base_url);
    try testing.expectEqual(@as(u16, 4318), collector.pin.getPort());
}

test "native serve telemetry authority admits only configured OTLP signal requests" {
    const testing = std.testing;
    const base = "https://collector.invalid/otlp";
    var session: Session = .{
        .allocator = testing.allocator,
        .io = testing.io,
        .configuration = (try Configuration.parse(base, "192.0.2.24", "/tmp/fixture-ca.pem")).?,
    };
    const expiry = Io.Clock.Timestamp.fromNow(testing.io, .{ .clock = .awake, .raw = .fromSeconds(1) });
    const admitted = (try pinCollector(&session, testing.io, .init(base ++ "/v1/traces"), .post, expiry)).?;
    try testing.expectEqual(@as(u16, 443), admitted.getPort());
    try testing.expect((try pinCollector(&session, testing.io, .init(base ++ "/v1/logs"), .delete, expiry)) == null);
    try testing.expect((try pinCollector(&session, testing.io, .init(base ++ "/redirect"), .post, expiry)) == null);
    try testing.expect((try pinCollector(&session, testing.io, .init("https://elsewhere.invalid/otlp/v1/traces"), .post, expiry)) == null);
}
