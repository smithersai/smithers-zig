//! Native plugin hook declarations and explicit callback injection.
const std = @import("std");
const scope = @import("../scope.zig");

pub const Json = std.json.Value;
pub const Kind = enum { sequential, parallel, first, waterfall };
pub const Order = enum { pre, normal, post };
pub const Target = enum { engine, harness };
pub const Declaration = struct { name: []const u8, kind: Kind };
pub const shared = [_]Declaration{
    .{ .name = "config", .kind = .waterfall },
    .{ .name = "configResolved", .kind = .parallel },
};

pub const Return = union(enum) {
    none,
    value: Json,
    option: ?Json,
};
pub const Handler = struct {
    context: ?*anyopaque = null,
    /// Outputs may borrow the call inputs or its arena until the call ends.
    run: *const fn (?*anyopaque, std.mem.Allocator, std.Io, []const Json) anyerror!Return,
};
pub const Hook = struct { name: []const u8, handler: Handler, order: Order = .normal };
pub const Predicate = struct {
    context: ?*anyopaque = null,
    run: *const fn (?*anyopaque, std.mem.Allocator, std.Io, Json) anyerror!bool,
};
pub const Apply = union(enum) { any, target: Target, predicate: Predicate };

/// Layer services are host-owned resources. Registered scope finalizers must
/// finish before their contexts are freed.
pub const Contribution = struct { key: []const u8, service: *const anyopaque };
pub const Services = struct {
    values: std.StringHashMapUnmanaged(*const anyopaque) = .empty,
    cache_environment: ?Json = null,

    pub fn get(services: *const Services, id: []const u8) ?*const anyopaque {
        return services.values.get(id);
    }
};
pub const Layer = struct {
    context: ?*anyopaque = null,
    build: *const fn (?*anyopaque, std.mem.Allocator, std.Io, *scope.Scope, *const Services, ?Json) anyerror![]const Contribution,
};

pub const Plugin = struct {
    name: []const u8,
    version: ?[]const u8 = null,
    enforce: Order = .normal,
    apply: Apply = .any,
    hooks: []const Hook = &.{},
    layer: ?Layer = null,
};
pub const Input = union(enum) { skipped, plugin: Plugin, preset: []const Input };
pub const Record = struct { plugin: []const u8, hook: []const u8, handler: Handler };
