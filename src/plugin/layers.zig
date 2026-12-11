//! Left-to-right native service composition with a sealed cache identity.
const std = @import("std");
const bounded = @import("../bounded_json.zig");
const scope = @import("../scope.zig");
const hooks = @import("hooks.zig");
const faults = @import("error.zig");
const resolve = @import("resolve.zig");
const config = @import("config.zig");

pub const cache_environment_service = "@smthrs/flow/Action/CurrentCacheEnvironment";

const composed_limits: bounded.StrictLimits = .{
    .max_bytes = config.limits.max_bytes + resolve.maximum_plugins * (6 * resolve.maximum_plugin_name_length + 4),
    .max_depth = config.limits.max_depth,
    .max_members = config.limits.max_members + resolve.maximum_plugins,
    .max_nodes = config.limits.max_nodes + resolve.maximum_plugins,
    .max_string_bytes = config.limits.max_string_bytes,
    .max_key_bytes = config.limits.max_key_bytes,
};

/// The caller closes the supplied scope before freeing `arena`, on success
/// or failure. Native layer builders publish only the provided service pointers.
pub fn build(resolved: *const resolve.Resolved, arena: *std.heap.ArenaAllocator, io: std.Io, lifetime: *scope.Scope, base: *const hooks.Services) faults.HostError!faults.Outcome(hooks.Services) {
    const allocation = arena.allocator();
    var services: hooks.Services = .{ .values = try base.values.clone(allocation) };
    _ = services.values.remove(cache_environment_service);
    for (resolved.plugins) |extension| {
        const layer = extension.layer orelse continue;
        try io.checkCancel();
        var environment: ?bounded.Result = if (resolved.cache_environment) |value|
            try bounded.admitStrict(arena.child_allocator, value, composed_limits, .{ .bounded_text = true })
        else
            null;
        defer if (environment) |*document| document.deinit();
        if (environment != null and environment.? == .refused) return .{ .fail = failed(extension.name) };
        const contributions = layer.build(layer.context, allocation, io, lifetime, &services, if (environment) |doc| doc.ok.value else null) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |host| return host,
            else => return .{ .fail = failed(extension.name) },
        };
        for (contributions) |contribution| {
            if (std.mem.eql(u8, contribution.key, cache_environment_service)) continue;
            if (contribution.key.len == 0 or !std.unicode.utf8ValidateSlice(contribution.key)) return .{ .fail = failed(extension.name) };
            const entry = try services.values.getOrPut(allocation, contribution.key);
            if (!entry.found_existing) entry.key_ptr.* = try allocation.dupe(u8, contribution.key);
            entry.value_ptr.* = contribution.service;
        }
    }
    if (resolved.cache_environment) |value| {
        const sealed = try bounded.admitStrict(allocation, value, composed_limits, .{ .bounded_text = true });
        if (sealed == .refused) return .{ .fail = .{ .code = .cache_environment_invalid, .message = "resolved cache environment exceeds its composition limits" } };
        services.cache_environment = sealed.ok.value;
    }
    return .{ .ok = services };
}
fn failed(name: []const u8) faults.PluginError {
    return .{ .code = .layer_failed, .message = "plugin failed to build its layer", .plugin = name };
}
