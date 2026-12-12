//! The headless Smithers plugin kernel, with native injected callbacks.
const std = @import("std");
const faults = @import("plugin/error.zig");

pub const config = @import("plugin/config.zig");
pub const manifest = @import("plugin/manifest.zig");
pub const bind = @import("plugin/bind.zig");
pub const when = @import("plugin/when.zig");
pub const json_schema = @import("plugin/json_schema.zig");
pub const keys = @import("plugin/keys.zig");
pub const contributions = @import("plugin/contribution.zig");
pub const load = @import("plugin/load.zig");
pub const hooks = @import("plugin/hooks.zig");
pub const resolution = @import("plugin/resolve.zig");
pub const dispatch = @import("plugin/dispatch.zig");
pub const layers = @import("plugin/layers.zig");
pub const PluginError = faults.PluginError;
pub const PluginErrorCode = faults.Code;
pub const Outcome = faults.Outcome;
pub const Plugin = hooks.Plugin;
pub const PluginInput = hooks.Input;
pub const Dispatcher = dispatch.Dispatcher;

pub const Kernel = struct {
    resolved: resolution.Resolved,
    configuration: config.Snapshot,
    observer: ?dispatch.Observer,
    observer_errors: []const PluginError,
    observations: std.heap.ArenaAllocator,

    pub fn dispatcher(kernel: *const Kernel) Dispatcher {
        return .{ .resolved = &kernel.resolved, .observer = kernel.observer };
    }

    pub fn deinit(kernel: *Kernel) void {
        kernel.observations.deinit();
        kernel.configuration.deinit();
        kernel.resolved.deinit();
        kernel.* = undefined;
    }
};

/// Resolves the input against the pre-hook configuration, threads `config`
/// patches, and runs `configResolved` observers on detached final snapshots.
/// Layer construction remains an explicit host operation on `Kernel.resolved`.
pub fn start(allocator: std.mem.Allocator, diagnostics: *std.heap.ArenaAllocator, io: std.Io, input: PluginInput, raw: hooks.Json, options: resolution.Options, observer: ?dispatch.Observer) (faults.HostError || std.Io.ConcurrentError)!Outcome(Kernel) {
    var initial = switch (try config.snapshot(allocator, diagnostics, raw)) {
        .ok => |value| value,
        .fail => |fault| return .{ .fail = fault },
    };
    defer initial.deinit();
    var resolved = switch (try resolution.resolve(allocator, diagnostics, io, input, &initial, options)) {
        .ok => |value| value,
        .fail => |fault| return .{ .fail = fault },
    };
    var admitted = false;
    defer if (!admitted) resolved.deinit();
    const dispatcher: Dispatcher = .{ .resolved = &resolved, .observer = observer };
    var pipeline: std.heap.ArenaAllocator = .init(allocator);
    defer pipeline.deinit();
    const updated = switch (try dispatcher.waterfall(&pipeline, io, "config", initial.value(), .{ .merge = mergeConfig })) {
        .ok => |value| value,
        .fail => |fault| return .{ .fail = try preserveFault(diagnostics.allocator(), fault) },
    };
    var snapshot = switch (try config.snapshot(allocator, diagnostics, updated)) {
        .ok => |value| value,
        .fail => |fault| return .{ .fail = fault },
    };
    errdefer snapshot.deinit();
    var observations: std.heap.ArenaAllocator = .init(allocator);
    errdefer observations.deinit();
    const failures = try dispatcher.parallel(&observations, io, "configResolved", &.{snapshot.value()});
    admitted = true;
    return .{ .ok = .{
        .resolved = resolved,
        .configuration = snapshot,
        .observer = observer,
        .observer_errors = failures,
        .observations = observations,
    } };
}

fn mergeConfig(_: ?*anyopaque, call: *std.heap.ArenaAllocator, _: std.Io, base: hooks.Json, patch: hooks.Json) faults.HostError!Outcome(hooks.Json) {
    var initial = switch (try config.snapshot(call.child_allocator, call, base)) {
        .ok => |value| value,
        .fail => |fault| return .{ .fail = fault },
    };
    defer initial.deinit();
    return switch (try config.merge(call.allocator(), call, &initial, patch)) {
        .ok => |merged| .{ .ok = merged.value() },
        .fail => |fault| .{ .fail = fault },
    };
}
fn preserveFault(allocator: std.mem.Allocator, fault: PluginError) std.mem.Allocator.Error!PluginError {
    var copy = fault;
    copy.message = try allocator.dupe(u8, fault.message);
    if (fault.path) |path| copy.path = try allocator.dupe(u8, path);
    if (fault.plugin) |name| copy.plugin = try allocator.dupe(u8, name);
    if (fault.hook) |name| copy.hook = try allocator.dupe(u8, name);
    return copy;
}

test {
    _ = config;
    _ = manifest;
    _ = bind;
    _ = when;
    _ = json_schema;
    _ = keys;
    _ = load;
}

test "plugin startup honors apply against initial config, hook precedence and lossy observers" {
    const Fixture = struct {
        var first: u8 = 1;
        var second: u8 = 2;
        var seen: std.atomic.Value(u8) = .init(0);

        fn enabled(_: ?*anyopaque, _: std.mem.Allocator, _: std.Io, input: hooks.Json) !bool {
            const controls = input.object.get("example").?.object;
            const flag = controls.get("enable").?.bool;
            controls.getPtr("enable").?.* = .{ .bool = false };
            return flag;
        }
        fn patch(pointer: ?*anyopaque, allocator: std.mem.Allocator, _: std.Io, args: []const hooks.Json) !hooks.Return {
            const mark: *const u8 = @ptrCast(@alignCast(pointer.?));
            const incoming = args[0].object.get("example").?.object;
            if (mark.* == 2) {
                try std.testing.expectEqual(@as(i64, 1), incoming.get("value").?.integer);
            } else {
                try std.testing.expect(incoming.get("value") == null);
            }
            incoming.getPtr("enable").?.* = .{ .bool = false };
            var inner: std.json.ObjectMap = .{};
            try inner.put(allocator, "value", .{ .integer = mark.* });
            var outer: std.json.ObjectMap = .{};
            try outer.put(allocator, "example", .{ .object = inner });
            return .{ .value = .{ .object = outer } };
        }
        fn observe(_: ?*anyopaque, _: std.mem.Allocator, _: std.Io, args: []const hooks.Json) !hooks.Return {
            const current = args[0].object.get("example").?.object;
            try std.testing.expect(current.get("enable").?.bool);
            seen.store(@intCast(current.get("value").?.integer), .monotonic);
            return error.InertObserverFailure;
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var diagnostics: std.heap.ArenaAllocator = .init(allocator);
    defer diagnostics.deinit();
    const initial = try std.json.parseFromSlice(hooks.Json, allocator, "{\"example\":{\"enable\":true}}", .{});
    defer initial.deinit();
    const environment = try std.json.parseFromSlice(hooks.Json, allocator, "{\"layers\":[\"base@1\"],\"capabilities\":{\"local\":[\"fs:read:/fixture\"]}}", .{});
    defer environment.deinit();
    const input: PluginInput = .{ .preset = &.{
        .{ .preset = &.{ .skipped, .{ .plugin = .{
            .name = "normal%40",
            .version = "2@3",
            .apply = .{ .predicate = .{ .run = Fixture.enabled } },
            .hooks = &.{
                .{ .name = "config", .handler = .{ .context = &Fixture.second, .run = Fixture.patch } },
                .{ .name = "configResolved", .handler = .{ .run = Fixture.observe } },
            },
        } } } },
        .{ .plugin = .{
            .name = "post@",
            .version = "1",
            .enforce = .post,
            .hooks = &.{.{ .name = "config", .order = .pre, .handler = .{ .context = &Fixture.first, .run = Fixture.patch } }},
        } },
        .{ .plugin = .{ .name = "ignored", .apply = .{ .target = .harness } } },
    } };
    const result = try start(allocator, &diagnostics, io, input, initial.value, .{ .cache_environment = environment.value }, null);
    try std.testing.expectEqual(.ok, std.meta.activeTag(result));
    var kernel = result.ok;
    defer kernel.deinit();
    try std.testing.expectEqual(@as(usize, 2), kernel.resolved.plugins.len);
    try std.testing.expectEqualStrings("normal%40", kernel.resolved.plugins[0].name);
    try std.testing.expectEqualStrings("post@", kernel.resolved.records("config")[0].plugin);
    try std.testing.expectEqual(@as(u8, 2), Fixture.seen.load(.monotonic));
    try std.testing.expectEqual(.hook_failed, kernel.observer_errors[0].code);
    try std.testing.expectEqualStrings("normal%40", kernel.observer_errors[0].plugin.?);
    try std.testing.expect(initial.value.object.get("example").?.object.get("enable").?.bool);
    try std.testing.expect(kernel.configuration.value().object.get("example").?.object.get("enable").?.bool);
    const layers_value = kernel.resolved.cache_environment.?.object.get("layers").?.array.items;
    try std.testing.expectEqualStrings("normal%2540@2%403", layers_value[0].string);
    try std.testing.expectEqualStrings("post%40@1", layers_value[1].string);
    try std.testing.expectEqualStrings("base@1", layers_value[2].string);
}

test "plugin resolution refuses repeated presets, duplicate names, unknown hooks and omitted cache versions" {
    const Fixture = struct {
        fn run(_: ?*anyopaque, _: std.mem.Allocator, _: std.Io, _: []const hooks.Json) !hooks.Return {
            return .none;
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var diagnostics: std.heap.ArenaAllocator = .init(allocator);
    defer diagnostics.deinit();
    var initial = (try config.snapshot(allocator, &diagnostics, config.empty)).ok;
    defer initial.deinit();
    const duplicate: PluginInput = .{ .preset = &.{ .{ .plugin = .{ .name = "repeat" } }, .{ .plugin = .{ .name = "repeat" } } } };
    const rejected = (try resolution.resolve(allocator, &diagnostics, io, duplicate, &initial, .{})).fail;
    try std.testing.expectEqual(.duplicate_name, rejected.code);
    try std.testing.expectEqualStrings("$[1].name", rejected.path.?);
    var repeated = [1]PluginInput{.skipped};
    const shared: PluginInput = .{ .preset = &.{ .{ .preset = &repeated }, .{ .preset = &repeated } } };
    const cycle = (try resolution.resolve(allocator, &diagnostics, io, shared, &initial, .{})).fail;
    try std.testing.expectEqual(.invalid_plugin, cycle.code);
    try std.testing.expectEqualStrings("$[1]", cycle.path.?);
    const unknown: PluginInput = .{ .plugin = .{ .name = "fixture", .hooks = &.{.{ .name = "on event", .handler = .{ .run = Fixture.run } }} } };
    const unknown_fault = (try resolution.resolve(allocator, &diagnostics, io, unknown, &initial, .{})).fail;
    try std.testing.expectEqual(.unknown_hook, unknown_fault.code);
    try std.testing.expectEqualStrings("$.hooks[\"on event\"]", unknown_fault.path.?);
    const no_version: PluginInput = .{ .plugin = .{ .name = "fixture" } };
    const cache = (try resolution.resolve(allocator, &diagnostics, io, no_version, &initial, .{ .cache_environment = config.empty })).fail;
    try std.testing.expectEqual(.cache_environment_invalid, cache.code);
    try std.testing.expectEqualStrings("$.version", cache.path.?);
}

test "plugin dispatch preserves first and sequential semantics and cancels a timed out handler" {
    const Fixture = struct {
        var cleaned: std.atomic.Value(bool) = .init(false);
        fn miss(_: ?*anyopaque, _: std.mem.Allocator, _: std.Io, _: []const hooks.Json) !hooks.Return {
            return .{ .option = null };
        }
        fn hit(_: ?*anyopaque, _: std.mem.Allocator, _: std.Io, _: []const hooks.Json) !hooks.Return {
            return .{ .option = .{ .string = "winner" } };
        }
        fn unexpected(_: ?*anyopaque, _: std.mem.Allocator, _: std.Io, _: []const hooks.Json) !hooks.Return {
            return error.ShouldNotRun;
        }
        fn delayed(_: ?*anyopaque, _: std.mem.Allocator, io: std.Io, _: []const hooks.Json) !hooks.Return {
            defer cleaned.store(true, .release);
            try io.sleep(.fromMilliseconds(5000), .awake);
            return .none;
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var diagnostics: std.heap.ArenaAllocator = .init(allocator);
    defer diagnostics.deinit();
    var initial = (try config.snapshot(allocator, &diagnostics, config.empty)).ok;
    defer initial.deinit();
    const input: PluginInput = .{ .preset = &.{
        .{ .plugin = .{ .name = "first", .hooks = &.{
            .{ .name = "choose", .handler = .{ .run = Fixture.miss } },
            .{ .name = "notify", .handler = .{ .run = Fixture.delayed } },
        } } },
        .{ .plugin = .{ .name = "second", .hooks = &.{
            .{ .name = "choose", .handler = .{ .run = Fixture.hit } },
            .{ .name = "notify", .handler = .{ .run = Fixture.unexpected } },
        } } },
        .{ .plugin = .{ .name = "third", .hooks = &.{.{ .name = "choose", .handler = .{ .run = Fixture.unexpected } }} } },
    } };
    var resolved = (try resolution.resolve(allocator, &diagnostics, io, input, &initial, .{
        .catalog = &.{ .{ .name = "choose", .kind = .first }, .{ .name = "notify", .kind = .sequential } },
        .handler_timeout_ms = 100,
    })).ok;
    defer resolved.deinit();
    const service: Dispatcher = .{ .resolved = &resolved };
    try std.testing.expectEqualStrings("winner", (try service.first(&diagnostics, io, "choose", &.{})).ok.?.string);
    const mismatch = (try service.sequential(&diagnostics, io, "choose", &.{})).fail;
    try std.testing.expectEqual(.hook_kind_mismatch, mismatch.code);
    const fault = (try service.sequential(&diagnostics, io, "notify", &.{})).fail;
    try std.testing.expectEqual(.hook_failed, fault.code);
    try std.testing.expectEqualStrings("first", fault.plugin.?);
    try std.testing.expect(Fixture.cleaned.load(.acquire));
}

test "plugin layer precedence seals cache identity for all providers and consumers" {
    const Scope = @import("scope.zig").Scope;
    const Fixture = struct {
        var first: u8 = 1;
        var second: u8 = 2;
        fn early(_: ?*anyopaque, allocator: std.mem.Allocator, _: std.Io, _: *Scope, available: *const hooks.Services, environment: ?hooks.Json) ![]const hooks.Contribution {
            try std.testing.expect(available.get("service") == null);
            try std.testing.expectEqualStrings("early@1", environment.?.object.get("layers").?.array.items[0].string);
            environment.?.object.getPtr("layers").?.* = .null;
            return allocator.dupe(hooks.Contribution, &.{
                .{ .key = "service", .service = &first },
                .{ .key = layers.cache_environment_service, .service = &first },
            });
        }
        fn late(_: ?*anyopaque, allocator: std.mem.Allocator, _: std.Io, _: *Scope, available: *const hooks.Services, environment: ?hooks.Json) ![]const hooks.Contribution {
            try std.testing.expectEqual(@as(*const anyopaque, &first), available.get("service").?);
            try std.testing.expect(available.get(layers.cache_environment_service) == null);
            try std.testing.expectEqualStrings("early@1", environment.?.object.get("layers").?.array.items[0].string);
            return allocator.dupe(hooks.Contribution, &.{.{ .key = "service", .service = &second }});
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var diagnostics: std.heap.ArenaAllocator = .init(allocator);
    defer diagnostics.deinit();
    const environment = try std.json.parseFromSlice(hooks.Json, allocator, "{\"layers\":[],\"capabilities\":{}}", .{});
    defer environment.deinit();
    const input: PluginInput = .{ .preset = &.{
        .{ .plugin = .{ .name = "late", .version = "2", .layer = .{ .build = Fixture.late } } },
        .{ .plugin = .{ .name = "early", .version = "1", .enforce = .pre, .layer = .{ .build = Fixture.early } } },
    } };
    var kernel = (try start(allocator, &diagnostics, io, input, config.empty, .{ .cache_environment = environment.value }, null)).ok;
    defer kernel.deinit();
    var lifetime: Scope = .init(allocator, io, .sequential);
    defer {
        var cleanup = lifetime.close(.success);
        cleanup.deinit();
    }
    const services = (try layers.build(&kernel.resolved, &diagnostics, io, &lifetime, &.{})).ok;
    try std.testing.expectEqual(@as(*const anyopaque, &Fixture.second), services.get("service").?);
    try std.testing.expectEqualStrings("early@1", kernel.resolved.cache_environment.?.object.get("layers").?.array.items[0].string);
    try std.testing.expectEqualStrings("early@1", services.cache_environment.?.object.get("layers").?.array.items[0].string);
}

test "parallel plugin observers honor the concurrency bound and report failures in declaration order" {
    const Fixture = struct {
        running: std.atomic.Value(usize) = .init(0),
        peak: std.atomic.Value(usize) = .init(0),
        both: std.Io.Event = .unset,
        const State = @This();
        const Observer = struct { fixture: *State, slow: bool, fail: bool };

        fn run(context: ?*anyopaque, _: std.mem.Allocator, io: std.Io, _: []const hooks.Json) !hooks.Return {
            const registration: *Observer = @ptrCast(@alignCast(context.?));
            const fixture = registration.fixture;
            const concurrent = fixture.running.fetchAdd(1, .seq_cst) + 1;
            _ = fixture.peak.fetchMax(concurrent, .seq_cst);
            defer _ = fixture.running.fetchSub(1, .seq_cst);
            if (concurrent == 2) fixture.both.set(io);
            if (registration.fail) {
                try fixture.both.waitTimeout(io, .{ .duration = .{ .clock = .awake, .raw = .fromMilliseconds(2000) } });
            }
            if (registration.slow) try io.sleep(.fromMilliseconds(10), .awake);
            if (registration.fail) return error.InertObserverFault;
            return .none;
        }
    };
    const allocator = std.testing.allocator;
    var runtime = std.Io.Threaded.init(allocator, .{ .async_limit = .nothing });
    defer runtime.deinit();
    const io = runtime.io();
    var fixture: Fixture = .{};
    var first: Fixture.Observer = .{ .fixture = &fixture, .slow = true, .fail = true };
    var second: Fixture.Observer = .{ .fixture = &fixture, .slow = false, .fail = true };
    var third: Fixture.Observer = .{ .fixture = &fixture, .slow = false, .fail = false };
    var diagnostics: std.heap.ArenaAllocator = .init(allocator);
    defer diagnostics.deinit();
    var initial = (try config.snapshot(allocator, &diagnostics, config.empty)).ok;
    defer initial.deinit();
    const input: PluginInput = .{ .preset = &.{
        .{ .plugin = .{ .name = "first", .hooks = &.{.{ .name = "event", .handler = .{ .context = &first, .run = Fixture.run } }} } },
        .{ .plugin = .{ .name = "second", .hooks = &.{.{ .name = "event", .handler = .{ .context = &second, .run = Fixture.run } }} } },
        .{ .plugin = .{ .name = "third", .hooks = &.{.{ .name = "event", .handler = .{ .context = &third, .run = Fixture.run } }} } },
    } };
    var resolved = (try resolution.resolve(allocator, &diagnostics, io, input, &initial, .{
        .catalog = &.{.{ .name = "event", .kind = .parallel }},
        .parallel_concurrency = 2,
    })).ok;
    defer resolved.deinit();
    const service: Dispatcher = .{ .resolved = &resolved };
    const failures = try service.parallel(&diagnostics, io, "event", &.{});
    try std.testing.expectEqual(@as(usize, 2), fixture.peak.load(.seq_cst));
    try std.testing.expectEqual(@as(usize, 2), failures.len);
    try std.testing.expectEqualStrings("first", failures[0].plugin.?);
    try std.testing.expectEqualStrings("second", failures[1].plugin.?);
}

test "canceling a plugin dispatch joins its handler and propagates cancellation" {
    const Fixture = struct {
        entered: std.Io.Event = .unset,
        cleaned: std.atomic.Value(bool) = .init(false),
        fn run(context: ?*anyopaque, _: std.mem.Allocator, io: std.Io, _: []const hooks.Json) !hooks.Return {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            defer fixture.cleaned.store(true, .release);
            fixture.entered.set(io);
            try io.sleep(.fromMilliseconds(5000), .awake);
            return .none;
        }
        fn invoke(dispatcher: Dispatcher, diagnostics: *std.heap.ArenaAllocator, io: std.Io) faults.HostError!Outcome([]const hooks.Return) {
            return dispatcher.sequential(diagnostics, io, "event", &.{});
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var fixture: Fixture = .{};
    var diagnostics: std.heap.ArenaAllocator = .init(allocator);
    defer diagnostics.deinit();
    var initial = (try config.snapshot(allocator, &diagnostics, config.empty)).ok;
    defer initial.deinit();
    const input: PluginInput = .{ .plugin = .{
        .name = "fixture",
        .hooks = &.{.{ .name = "event", .handler = .{ .context = &fixture, .run = Fixture.run } }},
    } };
    var resolved = (try resolution.resolve(allocator, &diagnostics, io, input, &initial, .{
        .catalog = &.{.{ .name = "event", .kind = .sequential }},
    })).ok;
    defer resolved.deinit();
    const service: Dispatcher = .{ .resolved = &resolved };
    var execution = try io.concurrent(Fixture.invoke, .{ service, &diagnostics, io });
    const ready = fixture.entered.waitTimeout(io, .{ .duration = .{ .clock = .awake, .raw = .fromMilliseconds(2000) } });
    const canceled = execution.cancel(io);
    try ready;
    try std.testing.expectError(error.Canceled, canceled);
    try std.testing.expect(fixture.cleaned.load(.acquire));
}
