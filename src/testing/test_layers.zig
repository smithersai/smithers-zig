//! Fresh TestHost and scoped layer acquisition for a single native test case.
const std = @import("std");
const scope_api = @import("../scope.zig");
const host_api = @import("test_host.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;

pub const Fixture = struct {
    allocator: Allocator,
    io: Io,
    host: *host_api.TestHost,
};

pub fn Layer(comptime Services: type) type {
    return struct {
        context: ?*anyopaque = null,
        acquire: *const fn (?*anyopaque, Fixture, *scope_api.Scope) anyerror!Services,
    };
}

pub fn Body(comptime Services: type, comptime Value: type) type {
    return struct {
        context: ?*anyopaque = null,
        /// Return values can own output allocations. They must not borrow the
        /// fixture, services or scoped resources released on return.
        run: *const fn (?*anyopaque, Fixture, Services, *scope_api.Scope) anyerror!Value,
    };
}

pub fn Result(comptime Value: type) type {
    return struct {
        outcome: union(enum) {
            success: Value,
            acquisition_failure: anyerror,
            body_failure: anyerror,
        },
        body_cleanup: scope_api.CloseReport,
        layer_cleanup: scope_api.CloseReport,

        pub fn deinit(result: *@This()) void {
            result.body_cleanup.deinit();
            result.layer_cleanup.deinit();
            result.* = undefined;
        }
    };
}

pub const Options = struct { host: host_api.Options = .{} };

/// Acquire a fresh runtime for each call. Body finalizers observe the body's
/// exit. Disposing an acquired layer follows ManagedRuntime's successful
/// disposal exit, and cleanup failures remain separate from the body result.
pub fn run(
    comptime Services: type,
    comptime Value: type,
    allocator: Allocator,
    io: Io,
    layer: Layer(Services),
    body: Body(Services, Value),
    options: Options,
) host_api.Error!Result(Value) {
    try io.checkCancel();
    const host = try host_api.TestHost.create(allocator, io, options.host);
    defer host.destroy();
    const fixture: Fixture = .{ .allocator = allocator, .io = io, .host = host };
    var layer_scope: scope_api.Scope = .init(allocator, io, .sequential);
    var body_scope: scope_api.Scope = .init(allocator, io, .sequential);
    const services = layer.acquire(layer.context, fixture, &layer_scope) catch |err| {
        const body_cleanup = body_scope.close(.success);
        const layer_cleanup = layer_scope.close(exitFor(err));
        return .{
            .outcome = .{ .acquisition_failure = err },
            .body_cleanup = body_cleanup,
            .layer_cleanup = layer_cleanup,
        };
    };
    const outcome = body.run(body.context, fixture, services, &body_scope) catch |err| {
        const body_cleanup = body_scope.close(exitFor(err));
        const layer_cleanup = layer_scope.close(.success);
        return .{
            .outcome = .{ .body_failure = err },
            .body_cleanup = body_cleanup,
            .layer_cleanup = layer_cleanup,
        };
    };
    const body_cleanup = body_scope.close(.success);
    const layer_cleanup = layer_scope.close(.success);
    return .{
        .outcome = .{ .success = outcome },
        .body_cleanup = body_cleanup,
        .layer_cleanup = layer_cleanup,
    };
}

fn exitFor(err: anyerror) scope_api.Exit {
    if (err == error.Canceled) return .{ .interrupted = null };
    return .{ .failure = err };
}

test {
    _ = @import("test_layers_conformance.zig");
}
