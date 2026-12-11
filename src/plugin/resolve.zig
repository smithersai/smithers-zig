//! Bounded plugin preset admission and deterministic hook precedence.
const std = @import("std");
const bounded = @import("../bounded_json.zig");
const json = @import("../rpc/json.zig");
const config = @import("config.zig");
const faults = @import("error.zig");
const hooks = @import("hooks.zig");

pub const maximum_plugin_depth = 64;
pub const maximum_plugins = 256;
pub const maximum_handlers = 1024;
pub const maximum_input_nodes = 4096;
pub const maximum_plugin_name_length = 256;
pub const default_parallel_concurrency = 16;
pub const maximum_parallel_concurrency = 256;
pub const default_handler_timeout = 30_000;
pub const maximum_handler_timeout = 600_000;

pub const Options = struct {
    target: hooks.Target = .engine,
    catalog: []const hooks.Declaration = &hooks.shared,
    cache_environment: ?hooks.Json = null,
    parallel_concurrency: usize = default_parallel_concurrency,
    handler_timeout_ms: u32 = default_handler_timeout,
};
pub const Resolved = struct {
    arena: *std.heap.ArenaAllocator,
    plugins: []const hooks.Plugin,
    kinds: std.StringHashMapUnmanaged(hooks.Kind),
    handlers: std.StringHashMapUnmanaged([]const hooks.Record),
    parallel_concurrency: usize,
    handler_timeout_ms: u32,
    cache_environment: ?hooks.Json,

    pub fn deinit(resolved: *Resolved) void {
        const allocator = resolved.arena.child_allocator;
        resolved.arena.deinit();
        allocator.destroy(resolved.arena);
        resolved.* = undefined;
    }

    pub fn hookKind(resolved: *const Resolved, name: []const u8) ?hooks.Kind {
        return resolved.kinds.get(name);
    }

    pub fn records(resolved: *const Resolved, name: []const u8) []const hooks.Record {
        return resolved.handlers.get(name) orelse &.{};
    }
};
const Admitted = struct { plugin: hooks.Plugin, path: []const u8, index: usize };

pub fn resolve(allocator: std.mem.Allocator, diagnostics: *std.heap.ArenaAllocator, io: std.Io, input: hooks.Input, initial: *const config.Snapshot, options: Options) faults.HostError!faults.Outcome(Resolved) {
    const errors = diagnostics.allocator();
    if (options.parallel_concurrency == 0 or options.parallel_concurrency > maximum_parallel_concurrency)
        return .{ .fail = .{ .code = .resource_limit, .message = "parallel concurrency must be between 1 and 256", .path = "$options.parallelConcurrency" } };
    if (options.handler_timeout_ms == 0 or options.handler_timeout_ms > maximum_handler_timeout)
        return .{ .fail = .{ .code = .resource_limit, .message = "handler timeout must be between 1 and 600000 milliseconds", .path = "$options.handlerTimeout" } };
    if (options.catalog.len > maximum_input_nodes)
        return .{ .fail = .{ .code = .resource_limit, .message = "hook catalog exceeds the plugin input node limit", .path = "$options.hooks" } };
    const arena = try allocator.create(std.heap.ArenaAllocator);
    arena.* = .init(allocator);
    var transferred = false;
    defer if (!transferred) {
        arena.deinit();
        allocator.destroy(arena);
    };
    const owned = arena.allocator();
    var kinds: std.StringHashMapUnmanaged(hooks.Kind) = .empty;
    for (options.catalog) |item| {
        if (!validName(item.name)) return .{ .fail = .{ .code = .invalid_plugin, .message = "plugin input contains an invalid hook name", .path = "$options.hooks" } };
        const entry = try kinds.getOrPut(owned, item.name);
        if (entry.found_existing) return .{ .fail = .{ .code = .invalid_plugin, .message = "plugin input contains a repeated hook name", .path = "$options.hooks" } };
        entry.key_ptr.* = try owned.dupe(u8, item.name);
        entry.value_ptr.* = item.kind;
    }
    for (hooks.shared) |required| {
        if (kinds.get(required.name)) |kind| {
            if (kind != required.kind) return .{ .fail = .{
                .code = .hook_kind_mismatch,
                .message = "shared hook kind differs from its kernel declaration",
                .hook = required.name,
                .path = try child(errors, "$options.hooks", required.name),
            } };
        }
    }

    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const temp = scratch.allocator();
    var admitted: std.ArrayList(Admitted) = .empty;
    if (try flatten(temp, errors, input, &admitted)) |fault| return .{ .fail = fault };
    var selected: std.ArrayList(Admitted) = .empty;
    for (admitted.items) |entry| {
        try io.checkCancel();
        const enabled = switch (entry.plugin.apply) {
            .any => true,
            .target => |target| target == options.target,
            .predicate => |predicate| enabled: {
                var copied = switch (try config.snapshot(allocator, diagnostics, initial.value())) {
                    .ok => |value| value,
                    .fail => |fault| return .{ .fail = fault },
                };
                defer copied.deinit();
                var call: std.heap.ArenaAllocator = .init(allocator);
                defer call.deinit();
                break :enabled predicate.run(predicate.context, call.allocator(), io, copied.value()) catch |err| switch (err) {
                    error.OutOfMemory, error.Canceled => |host| return host,
                    else => return .{ .fail = try problem(errors, .apply_failed, "plugin apply predicate failed", entry, ".apply", null) },
                };
            },
        };
        if (enabled) try selected.append(temp, entry);
    }
    var count: usize = 0;
    for (selected.items) |entry| {
        for (entry.plugin.hooks) |hook| {
            if (!kinds.contains(hook.name))
                return .{ .fail = try problem(errors, .unknown_hook, "plugin declares an unknown hook", entry, ".hooks", hook.name) };
            count += 1;
            if (count > maximum_handlers)
                return .{ .fail = try problem(errors, .resource_limit, "plugin handlers exceed the limit of 1024", entry, ".hooks", hook.name) };
        }
    }
    var names: std.StringHashMapUnmanaged(void) = .empty;
    for (selected.items) |entry| {
        const known = try names.getOrPut(temp, entry.plugin.name);
        if (known.found_existing)
            return .{ .fail = try problem(errors, .duplicate_name, "duplicate plugin name", entry, ".name", null) };
    }
    std.mem.sort(Admitted, selected.items, {}, before);
    const cache_environment = switch (try sealCache(owned, diagnostics, options.cache_environment, selected.items)) {
        .ok => |value| value,
        .fail => |fault| return .{ .fail = fault },
    };
    const plugins = try owned.alloc(hooks.Plugin, selected.items.len);
    for (selected.items, plugins) |entry, *slot| slot.* = try copyPlugin(owned, entry.plugin, kinds);

    var groups: std.StringHashMapUnmanaged(std.ArrayList(hooks.Record)) = .empty;
    for ([_]hooks.Order{ .pre, .normal, .post }) |order| {
        for (plugins) |plugin| {
            for (plugin.hooks) |hook| {
                if (hook.order != order) continue;
                const group = try groups.getOrPut(temp, hook.name);
                if (!group.found_existing) group.value_ptr.* = .empty;
                try group.value_ptr.append(owned, .{ .plugin = plugin.name, .hook = hook.name, .handler = hook.handler });
            }
        }
    }
    var records: std.StringHashMapUnmanaged([]const hooks.Record) = .empty;
    var iterator = groups.iterator();
    while (iterator.next()) |group| try records.put(owned, group.key_ptr.*, try group.value_ptr.toOwnedSlice(owned));
    transferred = true;
    return .{ .ok = .{
        .arena = arena,
        .plugins = plugins,
        .kinds = kinds,
        .handlers = records,
        .parallel_concurrency = options.parallel_concurrency,
        .handler_timeout_ms = options.handler_timeout_ms,
        .cache_environment = cache_environment,
    } };
}

fn flatten(allocator: std.mem.Allocator, errors: std.mem.Allocator, input: hooks.Input, admitted: *std.ArrayList(Admitted)) std.mem.Allocator.Error!?faults.PluginError {
    const Frame = struct { input: hooks.Input, path: []const u8, depth: usize };
    const Identity = struct { pointer: usize, len: usize };
    var stack: std.ArrayList(Frame) = .empty;
    var seen: std.AutoHashMapUnmanaged(Identity, void) = .empty;
    try stack.append(allocator, .{ .input = input, .path = "$", .depth = 0 });
    var nodes: usize = 0;
    while (stack.pop()) |frame| {
        nodes += 1;
        switch (frame.input) {
            .skipped => {},
            .plugin => |plugin| {
                if (admitted.items.len == maximum_plugins) return try limit(errors, frame.path, "plugin input exceeds the 256-plugin limit");
                const entry: Admitted = .{ .plugin = plugin, .path = frame.path, .index = admitted.items.len };
                if (try validatePlugin(allocator, errors, entry)) |fault| return fault;
                try admitted.append(allocator, entry);
            },
            .preset => |preset| {
                if (frame.depth >= maximum_plugin_depth) return try limit(errors, frame.path, "plugin input exceeds the depth limit of 64");
                if (preset.len > maximum_input_nodes - nodes - stack.items.len)
                    return try limit(errors, frame.path, "plugin input exceeds the 4096-node limit");
                if (preset.len == 0) continue;
                const key: Identity = .{ .pointer = @intFromPtr(preset.ptr), .len = preset.len };
                const visited = try seen.getOrPut(allocator, key);
                if (visited.found_existing) return .{
                    .code = .invalid_plugin,
                    .message = "plugin input contains a cycle or repeated preset array",
                    .path = try errors.dupe(u8, frame.path),
                };
                var index = preset.len;
                while (index > 0) {
                    index -= 1;
                    try stack.append(allocator, .{
                        .input = preset[index],
                        .path = try std.fmt.allocPrint(allocator, "{s}[{d}]", .{ frame.path, index }),
                        .depth = frame.depth + 1,
                    });
                }
            },
        }
    }
    return null;
}

fn validatePlugin(temp: std.mem.Allocator, errors: std.mem.Allocator, entry: Admitted) std.mem.Allocator.Error!?faults.PluginError {
    const plugin = entry.plugin;
    if (!validName(plugin.name)) return .{
        .code = .invalid_plugin,
        .message = "plugin input requires a bounded non-empty name",
        .path = try std.fmt.allocPrint(errors, "{s}.name", .{entry.path}),
    };
    if (plugin.version) |version| {
        if (!validName(version)) return try problem(errors, .invalid_plugin, "plugin input requires a bounded non-empty version", entry, ".version", null);
    }
    if (plugin.hooks.len > maximum_input_nodes)
        return try problem(errors, .resource_limit, "plugin input exceeds the hook declaration node limit", entry, ".hooks", null);
    var names: std.StringHashMapUnmanaged(void) = .empty;
    defer names.deinit(temp);
    for (plugin.hooks, 0..) |hook, index| {
        if (!validName(hook.name)) return .{
            .code = .invalid_plugin,
            .message = "plugin input contains an invalid hook name",
            .path = try std.fmt.allocPrint(errors, "{s}.hooks[{d}]", .{ entry.path, index }),
            .plugin = try errors.dupe(u8, plugin.name),
        };
        const found = try names.getOrPut(temp, hook.name);
        if (found.found_existing)
            return try problem(errors, .invalid_plugin, "plugin input contains a repeated hook name", entry, ".hooks", hook.name);
    }
    return null;
}

fn limit(allocator: std.mem.Allocator, path: []const u8, message: []const u8) std.mem.Allocator.Error!faults.PluginError {
    return .{ .code = .resource_limit, .message = message, .path = try allocator.dupe(u8, path) };
}
fn problem(allocator: std.mem.Allocator, code: faults.Code, message: []const u8, entry: Admitted, field: []const u8, hook: ?[]const u8) std.mem.Allocator.Error!faults.PluginError {
    const location = try std.fmt.allocPrint(allocator, "{s}{s}", .{ entry.path, field });
    return .{
        .code = code,
        .message = message,
        .path = if (hook) |name| try child(allocator, location, name) else location,
        .plugin = try allocator.dupe(u8, entry.plugin.name),
        .hook = if (hook) |name| try allocator.dupe(u8, name) else null,
    };
}
fn child(allocator: std.mem.Allocator, path: []const u8, key: []const u8) std.mem.Allocator.Error![]u8 {
    var end: usize = @min(key.len, 64);
    while (end < key.len and key[end] & 0xc0 == 0x80) end -= 1;
    const name = if (end == key.len) key else try std.fmt.allocPrint(allocator, "{s}...", .{key[0..end]});
    var dotted = name.len != 0 and (std.ascii.isAlphabetic(name[0]) or name[0] == '_' or name[0] == '$');
    if (dotted) for (name[1..]) |byte| {
        if (!std.ascii.isAlphanumeric(byte) and byte != '_' and byte != '$') {
            dotted = false;
            break;
        }
    };
    if (dotted) return std.fmt.allocPrint(allocator, "{s}.{s}", .{ path, name });
    const quoted = try std.json.Stringify.valueAlloc(allocator, name, .{});
    return std.fmt.allocPrint(allocator, "{s}[{s}]", .{ path, quoted });
}

fn validName(name: []const u8) bool {
    const size = json.utf16Length(name) orelse return false;
    if (size == 0 or size > maximum_plugin_name_length) return false;
    var content = false;
    var points = std.unicode.Utf8View.initUnchecked(name).iterator();
    while (points.nextCodepoint()) |point| switch (point) {
        0...31, 127...159 => return false,
        32, 0xa0, 0x1680, 0x2000...0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff => {},
        else => content = true,
    };
    return content;
}
fn before(_: void, lhs: Admitted, rhs: Admitted) bool {
    if (lhs.plugin.enforce != rhs.plugin.enforce) return @backingInt(lhs.plugin.enforce) < @backingInt(rhs.plugin.enforce);
    return lhs.index < rhs.index;
}
fn copyPlugin(allocator: std.mem.Allocator, plugin: hooks.Plugin, kinds: std.StringHashMapUnmanaged(hooks.Kind)) std.mem.Allocator.Error!hooks.Plugin {
    var copy = plugin;
    copy.name = try allocator.dupe(u8, plugin.name);
    if (plugin.version) |version| copy.version = try allocator.dupe(u8, version);
    const entries = try allocator.dupe(hooks.Hook, plugin.hooks);
    for (entries) |*entry| entry.name = kinds.getKey(entry.name).?;
    copy.hooks = entries;
    return copy;
}

fn sealCache(owned: std.mem.Allocator, diagnostics: *std.heap.ArenaAllocator, input: ?hooks.Json, plugins: []const Admitted) std.mem.Allocator.Error!faults.Outcome(?hooks.Json) {
    const environment = input orelse return .{ .ok = null };
    const errors = diagnostics.allocator();
    for (plugins) |entry| {
        if (entry.plugin.version == null)
            return .{ .fail = try problem(errors, .cache_environment_invalid, "cache environment requires a version for each selected plugin", entry, ".version", null) };
    }
    const result = try bounded.admitStrict(owned, environment, config.limits, .{ .bounded_text = true });
    if (result == .refused) return .{ .fail = .{
        .code = .cache_environment_invalid,
        .message = try std.fmt.allocPrint(errors, "cache environment {s}", .{result.refused.complaint}),
        .path = try std.fmt.allocPrint(errors, "$options.cacheEnvironment{s}", .{result.refused.path[1..]}),
    } };
    const decoded = result.ok.value;
    if (decoded != .object) return invalidCache();
    const layers = decoded.object.get("layers") orelse return invalidCache();
    const capabilities = decoded.object.get("capabilities") orelse return invalidCache();
    if (!nonemptyStrings(layers) or capabilities != .object) return invalidCache();
    for (capabilities.object.keys(), capabilities.object.values()) |key, items| {
        if (key.len == 0 or !nonemptyStrings(items)) return invalidCache();
    }
    var composed: std.json.Array = .init(owned);
    try composed.ensureTotalCapacity(plugins.len + layers.array.items.len);
    for (plugins) |entry| {
        const name = try escaped(owned, entry.plugin.name);
        const version = try escaped(owned, entry.plugin.version.?);
        composed.appendAssumeCapacity(.{ .string = try std.fmt.allocPrint(owned, "{s}@{s}", .{ name, version }) });
    }
    composed.appendSliceAssumeCapacity(layers.array.items);
    var record: std.json.ObjectMap = .{};
    try record.put(owned, "layers", .{ .array = composed });
    try record.put(owned, "capabilities", capabilities);
    return .{ .ok = .{ .object = record } };
}
fn escaped(allocator: std.mem.Allocator, name: []const u8) std.mem.Allocator.Error![]u8 {
    var bytes: std.ArrayList(u8) = .empty;
    for (name) |char| switch (char) {
        '%' => try bytes.appendSlice(allocator, "%25"),
        '@' => try bytes.appendSlice(allocator, "%40"),
        else => try bytes.append(allocator, char),
    };
    return bytes.toOwnedSlice(allocator);
}
fn nonemptyStrings(value: hooks.Json) bool {
    if (value != .array) return false;
    for (value.array.items) |item| if (item != .string or item.string.len == 0) return false;
    return true;
}
fn invalidCache() faults.Outcome(?hooks.Json) {
    return .{ .fail = .{
        .code = .cache_environment_invalid,
        .message = "cache environment does not match the complete cache identity schema",
        .path = "$options.cacheEnvironment",
    } };
}
