//! Reviewed native plans over descriptors from the guarded Markdown registry.
const std = @import("std");
const markdown = @import("../core/markdown.zig");
const limits = @import("../core/limits.zig");
const placement = @import("../core/placement.zig");
const crypto = @import("../crypto.zig");
const registry = @import("../registry.zig");
const authority = @import("../registry/authority.zig");
const json = @import("../rpc/json.zig");
const planner = @import("plan_write.zig");
const resume_run = @import("resume.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = json.Json;
const ResolveError = planner.Error || error{RegistryUnavailable};
const descriptor = registry.descriptor;

pub const Adapter = struct {
    registry: *registry.Registry,
    digest: crypto.Digest,

    pub fn declarations(adapter: *Adapter) planner.Registry {
        return .{ .context = adapter, .resolve = resolve };
    }

    pub fn pins(adapter: *Adapter) resume_run.Pins {
        return .{ .context = adapter, .current = pin };
    }

    fn resolve(context: ?*const anyopaque, arena: Allocator, io: Io, name: []const u8) ResolveError!?planner.Declaration {
        const adapter: *const Adapter = @ptrCast(@alignCast(context orelse return error.RegistryUnavailable));
        try io.checkCancel();
        var view = adapter.registry.view() catch |err| return registryError(err);
        defer view.deinit();
        const active = view.get(name) catch |err| switch (err) {
            error.NotFound => return null,
            else => return registryError(err),
        };
        if (active.body_kind != .Markdown) return error.RegistryUnavailable;
        const execution = (active.executionDigest(arena, adapter.digest) catch |err| return registryError(err)) orelse return error.RegistryUnavailable;
        const copied = registry.Descriptor.admit(arena, active.value) catch |err| return registryError(err);
        const binding = try arena.create(Binding);
        binding.* = .{ .registry = adapter.registry, .execution = execution, .entry = copied };
        var envelope: json.Object = .empty;
        for ([_][]const u8{ "capabilities", "flows" }) |field| {
            try envelope.put(arena, field, descriptor.field(copied.value, field) orelse return error.RegistryUnavailable);
        }
        try envelope.put(arena, "budget", descriptor.field(copied.value, "budget") orelse .{ .object = .empty });
        return .{
            .context = binding,
            .envelope = .{ .object = envelope },
            .execution_digest = &binding.execution,
            .decode = Binding.decode,
            .compile = Binding.compile,
        };
    }

    fn pin(context: ?*anyopaque, allocator: Allocator, io: Io, name: []const u8) ResolveError!?[]const u8 {
        const adapter: *Adapter = @ptrCast(@alignCast(context orelse return error.RegistryUnavailable));
        try io.checkCancel();
        var view = adapter.registry.view() catch |err| return registryError(err);
        defer view.deinit();
        const entry = view.get(name) catch |err| switch (err) {
            error.NotFound => return null,
            else => return registryError(err),
        };
        if (entry.body_kind != .Markdown) return null;
        const execution = (entry.executionDigest(allocator, adapter.digest) catch |err| return registryError(err)) orelse return null;
        var body = adapter.registry.loadBody(allocator, entry.*, execution) catch |err| switch (err) {
            error.BodyUnavailable, error.ExecutionChanged, error.NotFound => return null,
            else => return registryError(err),
        };
        defer body.deinit(allocator);
        return try allocator.dupe(u8, &execution);
    }
};

const Binding = struct {
    registry: *const registry.Registry,
    execution: [64]u8,
    entry: registry.Descriptor,

    fn decode(_: ?*anyopaque, allocator: Allocator, io: Io, input: Json) planner.BuildError!Json {
        try io.checkCancel();
        const fields = json.object(input) catch return error.InvalidInput;
        const args = json.field(fields, "args") catch return error.InvalidInput;
        var output: json.Object = .empty;
        try output.put(allocator, "args", .{ .string = try allocator.dupe(u8, args) });
        return .{ .object = output };
    }

    fn compile(context: ?*anyopaque, allocator: Allocator, io: Io, digest: crypto.Digest, plan_id: []const u8, input: Json) planner.BuildError!planner.Handoff {
        const binding: *const Binding = @ptrCast(@alignCast(context orelse return error.PlanningFailed));
        try io.checkCancel();
        var body = binding.registry.loadBody(allocator, binding.entry, binding.execution) catch |err| return buildError(err);
        defer body.deinit(allocator);
        var scratch: std.heap.ArenaAllocator = .init(allocator);
        defer scratch.deinit();
        const frontmatter = try declaration(scratch.allocator(), binding.entry);
        var lowered = markdown.lowerMarkdown(allocator, frontmatter, markdown.splitFrontmatter(body.bytes).body) catch |err| return buildError(err);
        defer lowered.deinit();
        return .{ .plan = lowered.planForReview(allocator, io, digest, plan_id, input) catch |err| return buildError(err) };
    }
};

const Budget = struct {
    tokens: ?u64 = null,
    milliseconds: ?u64 = null,
    usd: ?f64 = null,
    onExceeded: ?limits.BudgetOnExceeded = null,
    deadline: ?u64 = null,
};

const Sandbox = struct {
    provider: limits.SandboxProvider,
    network: ?Json = null,
    cpus: ?f64 = null,
    memoryMib: ?u64 = null,
    timeoutSecs: ?u64 = null,
};

fn declaration(allocator: Allocator, entry: registry.Descriptor) planner.BuildError!markdown.MarkdownFrontmatter {
    const fields = entry.value.object;
    const calls = try read([]const []const u8, allocator, fields.get("flows") orelse return error.PlanningFailed);
    const caps = try read([]const []const u8, allocator, fields.get("capabilities") orelse return error.PlanningFailed);
    const configured = fields.get("effects") orelse return error.PlanningFailed;
    const effect = try read(authority.Effects, allocator, configured);
    var result: markdown.MarkdownFrontmatter = .{
        .name = entry.name,
        .description = try read([]const u8, allocator, fields.get("description") orelse return error.PlanningFailed),
        .flows = calls,
        .capabilities = caps,
        .model_invocable = entry.model_invocable,
        .effects = .{ .reads = effect.reads, .writes = effect.writes, .mode = effect.mode, .on_conflict = effect.onConflict, .tier = effect.tier },
    };
    if (try option(fields.get("model") orelse return error.PlanningFailed)) |model| {
        result.model = switch (model) {
            .string => |seat| .{ .seat = seat },
            .array => .{ .succession = try read([]const []const u8, allocator, model) },
            else => return error.PlanningFailed,
        };
    }
    if (try option(fields.get("placement") orelse return error.PlanningFailed)) |chosen| {
        result.placement = try read(placement.Name, allocator, chosen);
    }
    if (fields.get("budget")) |budget| {
        const policy = try read(Budget, allocator, budget);
        if (policy.tokens != null or policy.milliseconds != null or policy.usd != null) {
            result.budget = .{ .tokens = policy.tokens, .milliseconds = policy.milliseconds, .usd = policy.usd, .on_exceeded = policy.onExceeded };
        }
        if (policy.deadline) |ms| result.deadline = .{ .milliseconds = @floatFromInt(ms) };
    }
    if (fields.get("sandbox")) |sandbox| {
        const chosen = try read(Sandbox, allocator, sandbox);
        var selection: limits.SandboxSelection = .{ .provider = chosen.provider, .cpus = chosen.cpus, .memory_mib = chosen.memoryMib, .timeout_secs = chosen.timeoutSecs };
        if (chosen.network) |network| selection.network = switch (network) {
            .string => |mode| if (std.mem.eql(u8, mode, "open")) .open else if (std.mem.eql(u8, mode, "none")) .none else return error.PlanningFailed,
            .object => |fields_| .{ .allow = try read([]const []const u8, allocator, fields_.get("allow") orelse return error.PlanningFailed) },
            else => return error.PlanningFailed,
        };
        result.sandbox = selection;
    }
    return result;
}

fn option(value: Json) planner.BuildError!?Json {
    const tag = descriptor.requiredString(value, "_tag") catch return error.PlanningFailed;
    if (std.mem.eql(u8, tag, "None")) return null;
    if (!std.mem.eql(u8, tag, "Some")) return error.PlanningFailed;
    return descriptor.field(value, "value") orelse error.PlanningFailed;
}

fn read(comptime T: type, arena: Allocator, value: Json) planner.BuildError!T {
    return std.json.parseFromValueLeaky(T, arena, value, .{}) catch |err| return buildError(err);
}

fn registryError(err: anyerror) ResolveError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        else => error.RegistryUnavailable,
    };
}

fn buildError(err: anyerror) planner.BuildError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        else => error.PlanningFailed,
    };
}

test "native Markdown planning resolves metadata first and binds the graph to measured source" {
    const Fixture = struct {
        const original = "---\ndescription: Review fixture\ncapabilities: []\n---\nSynthetic prompt.\n";
        reads: usize = 0,
        changed: bool = false,

        fn discover(_: ?*anyopaque, arena: Allocator, io: Io, source: registry.Source) registry.DiscoveryError!registry.SourceScan {
            var projector: registry.markdown.Projector = .{ .frontmatter = registry.markdown.local_frontmatter };
            const service = projector.service();
            const projected = try service.project(service.context, arena, io, .{
                .filename = "flow.mdx",
                .path = "/native-fixture/review/flow.mdx",
                .directory = "/native-fixture/review",
                .root = source.root,
                .path_name = "review",
                .metadata = original,
                .content_digest = crypto.Digest.standard.digest(original) catch return error.Unknown,
                .source = source,
            });
            return .{ .entries = try arena.dupe(Json, &.{projected.descriptor orelse return error.Unknown}) };
        }

        fn load(context: ?*anyopaque, arena: Allocator, _: Io, _: []const u8, _: []const u8, _: usize) registry.RegistryError![]u8 {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.BodyUnavailable));
            fixture.reads += 1;
            return arena.dupe(u8, if (fixture.changed) "changed document" else original);
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var fixture: Fixture = .{};
    var flows = try registry.Registry.init(
        allocator,
        io,
        .standard,
        .{ .context = null, .scan = Fixture.discover },
        .{ .context = &fixture, .read = Fixture.load },
        &.{.{ .root = "/native-fixture", .name = "project" }},
    );
    defer flows.deinit();
    var provider: Adapter = .{ .registry = &flows, .digest = .standard };
    const declared = provider.declarations();
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const flow = (try declared.resolve(declared.context, arena, io, "review")).?;
    try std.testing.expectEqual(@as(usize, 0), fixture.reads);
    try std.testing.expectEqual(@as(usize, 64), flow.execution_digest.?.len);
    try std.testing.expectError(error.InvalidInput, flow.decode.?(flow.context, arena, io, .null));
    const source = try std.json.parseFromSliceLeaky(Json, arena, "{\"args\":\"fixture\",\"discard\":true}", .{});
    const decoded = try flow.decode.?(flow.context, arena, io, source);
    try std.testing.expectEqual(@as(usize, 1), decoded.object.count());
    var review = try flow.compile.?(flow.context, arena, io, .standard, "plan-fixture", decoded);
    defer review.plan.deinit();
    try std.testing.expectEqualStrings("plan-fixture", review.plan.plan_id);
    try std.testing.expectEqualStrings("review", review.plan.flow);
    try std.testing.expectEqual(@as(usize, 1), fixture.reads);
    const pins_port = provider.pins();
    try std.testing.expectEqualStrings(flow.execution_digest.?, (try pins_port.current(pins_port.context, arena, io, "review")).?);
    fixture.changed = true;
    try std.testing.expect((try pins_port.current(pins_port.context, arena, io, "review")) == null);
    try std.testing.expectError(error.PlanningFailed, flow.compile.?(flow.context, arena, io, .standard, "stale", decoded));
}
