//! Scoped TestHost with one isolated namespace and no host process authority.
const std = @import("std");
const capability = @import("../capability.zig");
const jj = @import("../jj.zig");
const kernel = @import("../kernel.zig");
const scope_api = @import("../scope.zig");
const clock_api = @import("clock.zig");
const test_process = @import("test_process.zig");
pub const memory_fs = @import("memory_fs.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;

pub const Error = memory_fs.PlatformError || test_process.Error || clock_api.Error || error{TestHostClosed};
pub const DenialError = Io.Cancelable || error{TestHostClosed};
pub const HttpFailure = struct {
    pub const Reason = enum { TransportError };
    pub const Cause = enum { HttpUnavailable };
    pub const Stage = enum { request, resolve, delivery };

    reason: Reason = .TransportError,
    cause: Cause = .HttpUnavailable,
    stage: Stage = .request,
    method: ?std.http.Method = null,
    message: []const u8 = "HTTP is unavailable on this host",
};

pub const JjFailure = struct {
    code: jj.JjErrorCode = .not_installed,
    module: []const u8 = "BrowserJj",
    method: []const u8,
    command: []const u8,
    message: []const u8 = "jj is not available in the browser",
};

pub const Denial = union(enum) { http: HttpFailure, jujutsu: JjFailure };

pub const DenialLog = struct {
    allocator: Allocator,
    entries: []Denial,
    dropped: usize,

    pub fn deinit(log: *DenialLog) void {
        log.allocator.free(log.entries);
        log.* = undefined;
    }
};

pub const Options = struct {
    files: []const memory_fs.Seed = &.{},
    commands: []const test_process.Script = &.{},
    filesystem: memory_fs.Options = .{},
    processes: test_process.Host.Options = .{},
    clock: clock_api.TestClock.Options = .{},
    /// The caller owns a borrowed clock and closes it after joining its users.
    borrowed_clock: ?*clock_api.TestClock = null,
    max_denials: usize = 256,
};

const jj_failures = std.EnumArray(kernel.JjAction, JjFailure).init(.{
    .@"jj:status" = .{ .method = "status", .command = "jj status" },
    .@"jj:diff" = .{ .method = "diff", .command = "jj diff" },
    .@"jj:snapshot" = .{ .method = "snapshot", .command = "jj snapshot" },
    .@"jj:restore" = .{ .method = "restore", .command = "jj restore" },
    .@"jj:workspace-add" = .{ .method = "workspaceAdd", .command = "jj workspace add" },
    .@"jj:workspace-forget" = .{ .method = "workspaceForget", .command = "jj workspace forget" },
    .@"jj:root" = .{ .method = "root", .command = "jj root" },
    .@"jj:revert" = .{ .method = "revert", .command = "jj revert" },
    .@"jj:op-restore" = .{ .method = "opRestore", .command = "jj op restore" },
});

/// Every create starts a new mount and seeded clock (or borrows the caller's).
/// Borrow adapters until close, join callers, then destroy the stable host.
pub const TestHost = struct {
    allocator: Allocator,
    io: Io,
    fs: memory_fs.MemoryFs,
    process: test_process.Host,
    own_clock: clock_api.TestClock,
    clock_port: *clock_api.TestClock,
    log: []Denial,
    log_len: usize = 0,
    dropped: usize = 0,
    mutex: Io.Mutex = .init,
    closed: bool = false,

    pub fn create(allocator: Allocator, io: Io, options: Options) Error!*TestHost {
        const host = try allocator.create(TestHost);
        errdefer allocator.destroy(host);
        host.* = .{
            .allocator = allocator,
            .io = io,
            .fs = try .init(allocator, io, options.files, options.filesystem),
            .process = undefined,
            .own_clock = .init(io, options.clock),
            .clock_port = undefined,
            .log = undefined,
        };
        errdefer host.fs.deinit();
        host.clock_port = options.borrowed_clock orelse &host.own_clock;
        host.log = try allocator.alloc(Denial, options.max_denials);
        errdefer allocator.free(host.log);
        var processes = options.processes;
        // The interpreter and the rest of this host see the same directory tree.
        processes.directory = host.fs.workingDirectory();
        host.process = try .init(allocator, io, .testClock(host.clock_port), options.commands, processes);
        return host;
    }

    /// Close the resources on scope exit. The owner destroys the bundle after
    /// the scope has closed and its callers have joined.
    pub fn bindScope(host: *TestHost, scope: *scope_api.Scope) anyerror!void {
        errdefer host.close();
        try scope.addFinalizerExit(.{ .context = host, .run = scopeClose });
    }

    fn scopeClose(context: ?*anyopaque, _: Io, _: scope_api.Exit) anyerror!void {
        fromContext(context).close();
    }

    pub fn close(host: *TestHost) void {
        {
            host.mutex.lockUncancelable(host.io);
            defer host.mutex.unlock(host.io);
            host.closed = true;
        }
        host.process.close();
        host.fs.close();
        if (host.clock_port == &host.own_clock) host.own_clock.close();
    }

    pub fn destroy(host: *TestHost) void {
        host.close();
        host.process.deinit();
        host.fs.deinit();
        const allocator = host.allocator;
        allocator.free(host.log);
        allocator.destroy(host);
    }

    pub fn clock(host: *TestHost) *clock_api.TestClock {
        return host.clock_port;
    }

    /// Advances to the first ready clock sleeper or the given target and
    /// publishes all process transitions due at the resulting instant.
    pub fn advanceToward(host: *TestHost, milliseconds: u64) Error!clock_api.Advancement {
        try host.mutex.lock(host.io);
        defer host.mutex.unlock(host.io);
        if (host.closed) return error.TestHostClosed;
        const result = try host.clock_port.advanceToward(milliseconds);
        try host.process.tick();
        return result;
    }

    pub fn kernelHost(host: *TestHost, ceiling: *const capability.CapabilitySet, grants: kernel.GrantStore) kernel.Host {
        return .{
            .root = "/",
            .io = host.io,
            .allocator = host.allocator,
            .ceiling = ceiling,
            .grants = grants,
            .fs = host.fs.service(),
            .process = host.process.service(),
            .http = host.http(),
            .jj = host.jujutsu(),
        };
    }

    pub fn http(host: *TestHost) kernel.HttpClient {
        return .{ .context = host, .resolve = resolveHttp, .send = sendHttp };
    }

    pub fn jujutsu(host: *TestHost) kernel.Jj {
        return .{ .context = host, .execute = executeJj };
    }

    /// Preserve the tagged transport refusal without retaining the URI or body.
    pub fn rejectHttp(host: *TestHost, request: kernel.HttpRequest) DenialError!HttpFailure {
        const failure: HttpFailure = .{ .method = request.method };
        try host.record(.{ .http = failure });
        return failure;
    }

    /// Preserve the browser refusal's method, command and code without
    /// retaining the workspace, resource or caller arguments.
    pub fn rejectJj(host: *TestHost, request: kernel.JjRequest) DenialError!JjFailure {
        const failure = jj_failures.get(request.action);
        try host.record(.{ .jujutsu = failure });
        return failure;
    }

    /// Returns caller-owned, payload-free refusal evidence, including after close.
    pub fn denials(host: *TestHost, allocator: Allocator) (Allocator.Error || Io.Cancelable)!DenialLog {
        try host.mutex.lock(host.io);
        defer host.mutex.unlock(host.io);
        return .{ .allocator = allocator, .entries = try allocator.dupe(Denial, host.log[0..host.log_len]), .dropped = host.dropped };
    }

    fn record(host: *TestHost, denial: Denial) DenialError!void {
        try host.mutex.lock(host.io);
        defer host.mutex.unlock(host.io);
        if (host.closed) return error.TestHostClosed;
        if (host.log_len == host.log.len) {
            host.dropped +|= 1;
            return;
        }
        host.log[host.log_len] = denial;
        host.log_len += 1;
    }

    fn resolveHttp(context: ?*anyopaque, _: Allocator, io: Io, _: []const u8) kernel.HostError!kernel.PinnedEndpoint {
        try io.checkCancel();
        fromContext(context).record(.{ .http = .{ .stage = .resolve } }) catch |err| return hostError(err);
        return error.HostUnavailable;
    }

    fn sendHttp(context: ?*anyopaque, _: Allocator, io: Io, _: kernel.PinnedEndpoint, input: kernel.HttpRequest) kernel.HostError!kernel.HttpResponse {
        try io.checkCancel();
        fromContext(context).record(.{ .http = .{ .stage = .delivery, .method = input.method } }) catch |err| return hostError(err);
        return error.HostUnavailable;
    }

    fn executeJj(context: ?*anyopaque, _: Allocator, io: Io, _: []const u8, _: ?kernel.Target, request: kernel.JjRequest) kernel.HostError![]u8 {
        try io.checkCancel();
        _ = fromContext(context).rejectJj(request) catch |err| return hostError(err);
        return error.HostUnavailable;
    }

    fn fromContext(context: ?*anyopaque) *TestHost {
        return @ptrCast(@alignCast(context.?));
    }

    fn hostError(err: DenialError) kernel.HostError {
        return switch (err) {
            error.Canceled => error.Canceled,
            error.TestHostClosed => error.HostUnavailable,
        };
    }
};

test {
    _ = @import("test_host_conformance.zig");
}
