//! Capability checks around the injected platform service slots.
const std = @import("std");
const cap = @import("capability.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;

pub const host_service_ids = [_][]const u8{
    "effect/FileSystem",
    "effect/Path",
    "effect/process/ChildProcessSpawner",
    "@smthrs/jj/Jj",
    "effect/HttpClient",
};

pub const HostError = Allocator.Error || std.Io.Cancelable || error{
    PermissionDenied,
    PermissionRequired,
    GrantStoreError,
    HostUnavailable,
    InvalidResource,
    ResourceLimit,
    ProcessConfinementUnavailable,
};

pub const GrantStore = struct {
    context: ?*anyopaque,
    check: *const fn (?*anyopaque, Allocator, std.Io, cap.Capability, Json) HostError!void,
};

pub const Target = struct {
    /// Canonical capability resource determined by the host's containment resolver.
    resource: []const u8,
    /// Owns a resolved file, descriptor or pinned directory address until release.
    context: ?*anyopaque,
    release: *const fn (?*anyopaque, std.Io) void,
};

pub const FileSystem = struct {
    context: ?*anyopaque,
    resolve: *const fn (?*anyopaque, Allocator, std.Io, []const u8, []const u8, Access) HostError!Target,
    read: *const fn (?*anyopaque, Allocator, std.Io, Target, usize) HostError![]u8,
    write: *const fn (?*anyopaque, std.Io, Target, []const u8) HostError!void,

    pub const Access = enum { read, write };
};

pub const Command = struct {
    argv: []const []const u8,
    cwd: ?[]const u8 = null,
    environment: ?*const std.process.Environ.Map = null,
    stdout_limit: usize,
    stderr_limit: usize,
    timeout: std.Io.Timeout,
    output: ?CommandOutput = null,
};

/// Optional progress receiver for a single invocation. Captured bytes are
/// independent of the progress sink. Callbacks borrow the supplied fragment.
pub const CommandOutput = struct {
    pub const Stream = enum { stdout, stderr };

    context: ?*anyopaque,
    chunk: *const fn (?*anyopaque, std.Io, Stream, []const u8) void,
    close: *const fn (?*anyopaque, std.Io) void,
};

pub const ChildProcessSpawner = struct {
    context: ?*anyopaque,
    contained: bool,
    run: *const fn (?*anyopaque, Allocator, std.Io, Target, Command) HostError!std.process.RunResult,
};

pub const HttpRequest = struct {
    uri: []const u8,
    method: std.http.Method,
    body: ?[]const u8 = null,
    limit: usize,
};

pub const PinnedEndpoint = struct {
    resource: []const u8,
    private: bool,
    context: ?*anyopaque,
    release: *const fn (?*anyopaque, std.Io) void,
};

pub const HttpResponse = struct { status: std.http.Status, body: []u8 };

pub const HttpClient = struct {
    context: ?*anyopaque,
    /// Resolves and classifies the address. The transport uses the same pinned endpoint for delivery.
    resolve: *const fn (?*anyopaque, Allocator, std.Io, []const u8) HostError!PinnedEndpoint,
    send: *const fn (?*anyopaque, Allocator, std.Io, PinnedEndpoint, HttpRequest) HostError!HttpResponse,
};

pub const JjAction = enum {
    @"jj:status",
    @"jj:diff",
    @"jj:snapshot",
    @"jj:restore",
    @"jj:workspace-add",
    @"jj:workspace-forget",
    @"jj:root",
    @"jj:revert",
    @"jj:op-restore",
};

pub const JjRequest = struct { action: JjAction, resource: []const u8, arguments: []const []const u8 = &.{} };

pub const Jj = struct {
    context: ?*anyopaque,
    execute: *const fn (?*anyopaque, Allocator, std.Io, []const u8, ?Target, JjRequest) HostError![]u8,
};

pub const Host = struct {
    root: []const u8,
    io: std.Io,
    allocator: Allocator,
    ceiling: *const cap.CapabilitySet,
    grants: GrantStore,
    fs: FileSystem,
    process: ChildProcessSpawner,
    http: HttpClient,
    jj: Jj,

    /// Resolves a lexical path. Platform adapters still own containment and symlink handling.
    pub fn path(host: Host, value: []const u8) HostError![]u8 {
        if (value.len == 0 or std.mem.indexOfScalar(u8, value, 0) != null or !std.fs.path.isAbsolute(host.root)) {
            return error.InvalidResource;
        }
        return std.fs.path.resolve(host.allocator, &.{ host.root, value });
    }

    pub fn readFile(host: Host, value: []const u8, limit: usize) HostError![]u8 {
        const absolute = try host.path(value);
        defer host.allocator.free(absolute);
        const target = try host.fs.resolve(host.fs.context, host.allocator, host.io, host.root, absolute, .read);
        defer target.release(target.context, host.io);
        try host.check(.@"fs:read", target.resource, .null);
        const bytes = try host.fs.read(host.fs.context, host.allocator, host.io, target, limit);
        errdefer host.allocator.free(bytes);
        if (bytes.len > limit) return error.ResourceLimit;
        return bytes;
    }

    pub fn writeFile(host: Host, value: []const u8, bytes: []const u8) HostError!void {
        const absolute = try host.path(value);
        defer host.allocator.free(absolute);
        const target = try host.fs.resolve(host.fs.context, host.allocator, host.io, host.root, absolute, .write);
        defer target.release(target.context, host.io);
        try host.check(.@"fs:write", target.resource, .null);
        return host.fs.write(host.fs.context, host.io, target, bytes);
    }

    pub fn spawn(host: Host, command: Command) HostError!std.process.RunResult {
        if (!host.process.contained) return error.ProcessConfinementUnavailable;
        if (command.argv.len == 0 or command.timeout == .none) return error.InvalidResource;
        for (command.argv) |argument| if (std.mem.indexOfScalar(u8, argument, 0) != null) return error.InvalidResource;
        const absolute = try host.path(command.cwd orelse ".");
        defer host.allocator.free(absolute);
        const target = try host.fs.resolve(host.fs.context, host.allocator, host.io, host.root, absolute, .read);
        defer target.release(target.context, host.io);
        try host.check(.@"proc:spawn", command.argv[0], .null);
        try host.check(.@"fs:read", target.resource, .null);
        var pinned = command;
        pinned.cwd = null;
        const result = try host.process.run(host.process.context, host.allocator, host.io, target, pinned);
        errdefer host.allocator.free(result.stdout);
        errdefer host.allocator.free(result.stderr);
        if (result.stdout.len > command.stdout_limit or result.stderr.len > command.stderr_limit) return error.ResourceLimit;
        return result;
    }

    pub fn request(host: Host, input: HttpRequest) HostError!HttpResponse {
        const uri = std.Uri.parse(input.uri) catch return error.InvalidResource;
        if (uri.host == null or uri.user != null or uri.password != null or uri.fragment != null) return error.InvalidResource;
        if (!std.ascii.eqlIgnoreCase(uri.scheme, "https") and !std.ascii.eqlIgnoreCase(uri.scheme, "http")) {
            return error.InvalidResource;
        }
        const action: cap.Action = switch (input.method) {
            .GET, .HEAD, .OPTIONS => .@"net:get",
            else => .@"net:post",
        };
        try host.check(action, input.uri, .null);
        const endpoint = try host.http.resolve(host.http.context, host.allocator, host.io, input.uri);
        defer endpoint.release(endpoint.context, host.io);
        if (!std.mem.eql(u8, input.uri, endpoint.resource)) try host.check(action, endpoint.resource, .null);
        if (endpoint.private) try host.check(.@"net:private", endpoint.resource, .null);
        const response = try host.http.send(host.http.context, host.allocator, host.io, endpoint, input);
        errdefer host.allocator.free(response.body);
        if (response.body.len > input.limit) return error.ResourceLimit;
        return response;
    }

    pub fn jujutsu(host: Host, request_data: JjRequest) HostError![]u8 {
        const action = std.meta.stringToEnum(cap.Action, @tagName(request_data.action)) orelse return error.InvalidResource;
        if (request_data.action == .@"jj:workspace-add" or request_data.action == .@"jj:root") {
            const access: FileSystem.Access = if (request_data.action == .@"jj:workspace-add") .write else .read;
            const absolute = try host.path(request_data.resource);
            defer host.allocator.free(absolute);
            const target = try host.fs.resolve(host.fs.context, host.allocator, host.io, host.root, absolute, access);
            defer target.release(target.context, host.io);
            try host.check(action, target.resource, .null);
            if (access == .write) try host.check(.@"fs:write", target.resource, .null);
            var pinned = request_data;
            pinned.resource = target.resource;
            return host.jj.execute(host.jj.context, host.allocator, host.io, host.root, target, pinned);
        }
        try host.check(action, request_data.resource, .null);
        return host.jj.execute(host.jj.context, host.allocator, host.io, host.root, null, request_data);
    }

    fn check(host: Host, action: cap.Action, resource: []const u8, meta: Json) HostError!void {
        const request_data = cap.Capability.init(action, resource) catch return error.InvalidResource;
        if (!host.ceiling.allows(request_data)) return error.PermissionDenied;
        return host.grants.check(host.grants.context, host.allocator, host.io, request_data, meta);
    }
};

test "kernel checks network and private endpoint authority before delivery" {
    const Harness = struct {
        lookups: u32 = 0,
        deliveries: u32 = 0,
        releases: u32 = 0,

        fn check(_: ?*anyopaque, _: Allocator, _: std.Io, _: cap.Capability, _: Json) HostError!void {}

        fn resolve(context: ?*anyopaque, _: Allocator, _: std.Io, uri: []const u8) HostError!PinnedEndpoint {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            self.lookups += 1;
            return .{ .resource = uri, .private = true, .context = self, .release = release };
        }

        fn release(context: ?*anyopaque, _: std.Io) void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            self.releases += 1;
        }

        fn send(context: ?*anyopaque, allocator: Allocator, _: std.Io, endpoint: PinnedEndpoint, input: HttpRequest) HostError!HttpResponse {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            self.deliveries += 1;
            if (!std.mem.eql(u8, endpoint.resource, input.uri)) return error.InvalidResource;
            return .{ .status = .ok, .body = try allocator.dupe(u8, "ok") };
        }
    };
    const allocator = std.testing.allocator;
    var harness: Harness = .{};
    const read = try cap.parsePattern("net:get:https://example.invalid/items");
    const private = try cap.parsePattern("net:private:https://example.invalid/items");
    var public: cap.CapabilitySet = try .fromPatterns(allocator, &.{read});
    defer public.deinit();
    var allowed: cap.CapabilitySet = try .fromPatterns(allocator, &.{ read, private });
    defer allowed.deinit();
    var host: Host = .{
        .root = "/workspace",
        .io = std.testing.io,
        .allocator = allocator,
        .ceiling = &public,
        .grants = .{ .context = null, .check = Harness.check },
        .fs = undefined,
        .process = undefined,
        .http = .{ .context = &harness, .resolve = Harness.resolve, .send = Harness.send },
        .jj = undefined,
    };
    const request_data: HttpRequest = .{ .uri = "https://example.invalid/items", .method = .GET, .limit = 8 };
    try std.testing.expectError(error.PermissionDenied, host.request(.{ .uri = request_data.uri, .method = .POST, .limit = 8 }));
    try std.testing.expectEqual(@as(u32, 0), harness.lookups);
    try std.testing.expectError(error.PermissionDenied, host.request(request_data));
    try std.testing.expectEqual(@as(u32, 0), harness.deliveries);
    host.ceiling = &allowed;
    const delivered = try host.request(request_data);
    defer allocator.free(delivered.body);
    try std.testing.expectEqualStrings("ok", delivered.body);
    try std.testing.expectEqual(@as(u32, 2), harness.releases);
}
