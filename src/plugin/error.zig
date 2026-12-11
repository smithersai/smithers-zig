//! Typed failures from the pinned plugin kernel.
const std = @import("std");

pub const Code = enum {
    duplicate_name,
    unknown_hook,
    hook_kind_mismatch,
    invalid_plugin,
    apply_failed,
    config_invalid,
    cache_environment_invalid,
    invalid_hook_result,
    resource_limit,
    hook_failed,
    layer_failed,
};

pub const PluginError = struct {
    _tag: []const u8 = "flows/plugin/PluginError",
    code: Code,
    message: []const u8,
    plugin: ?[]const u8 = null,
    hook: ?[]const u8 = null,
    path: ?[]const u8 = null,

    pub fn withContext(fault: PluginError, plugin: []const u8, hook: []const u8) PluginError {
        var copy = fault;
        copy.plugin = plugin;
        copy.hook = hook;
        return copy;
    }
};

pub const HostError = std.mem.Allocator.Error || std.Io.Cancelable;

pub fn Outcome(comptime T: type) type {
    return union(enum) { ok: T, fail: PluginError };
}
