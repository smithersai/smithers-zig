//! Reopens the pinned plan's source world and measures only settled producer outputs.
const std = @import("std");
const canonical = @import("../canonical.zig");
const capability = @import("../capability.zig");
const crypto = @import("../crypto.zig");
const dispatch = @import("../engine_plan_dispatch.zig");
const keys = @import("../keys.zig");
const plan = @import("../plan.zig");
const observed_path = @import("../plan/observed_path.zig");
const runs = @import("../run_store_upstream.zig");
const inputs = @import("plan_inputs.zig");
const projection = inputs.projection;
const snapshot_wire = @import("plan_input_snapshot.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const files = plan.file_set;
const Read = plan.dispatch_identity.Hermetic.Read;
const Paths = std.StringHashMapUnmanaged(void);
pub const Error = inputs.Error || plan.Error || dispatch.SchedulerError;

pub const Scope = struct {
    run_id: []const u8,
    plan_id: []const u8,
    node: ?*const plan.PlanNode = null,
    authority: ?*const capability.CapabilitySet,
};

/// All paths are workspace-relative. The host performs admission and
/// physical I/O within the supplied authority before returning evidence.
pub const Host = struct {
    context: ?*anyopaque,
    expand: *const fn (?*anyopaque, Allocator, Io, Scope, Expansion) dispatch.SchedulerError![]const []const u8,
    is_file: *const fn (?*anyopaque, Io, Scope, []const u8) dispatch.SchedulerError!bool,
    fingerprint: *const fn (?*anyopaque, Allocator, Io, Scope, []const []const u8) dispatch.SchedulerError![]const inputs.Pin,

    pub const Expansion = union(enum) { glob: files.Glob, tree: []const u8 };
};

pub const Admission = struct {
    run_id: []const u8,
    owner: runs.OwnerId,
    candidate: plan.Plan,
    environment: keys.StoredKey,
    authority: ?*const capability.CapabilitySet = null,
};

pub const World = struct {
    arena: std.heap.ArenaAllocator,
    compiled: plan.Plan,
    run_id: []const u8,
    environment: keys.StoredKey,
    host: Host,
    names: std.StringHashMapUnmanaged(usize) = .empty,
    observations: []?[]const inputs.Read,
    retained: std.ArrayList(inputs.Observation) = .empty,
    pins: projection.Pins = .empty,

    pub fn open(allocator: Allocator, io: Io, digest: crypto.Digest, store: inputs.Store, admission: Admission, host: Host) Error!World {
        return restore(allocator, io, digest, store, admission, host, .{ .admit = &.{} });
    }

    pub const Opening = union(enum) {
        /// May observe ordinary generations for the first time. Every listed
        /// merge generation already committed its own observation atomically.
        admit: []const u53,
        committed,
    };

    pub fn restore(allocator: Allocator, io: Io, digest: crypto.Digest, store: inputs.Store, admission: Admission, host: Host, mode: Opening) Error!World {
        var world = try init(allocator, digest, admission, host);
        errdefer world.deinit();
        const base = world.compiled.base_digest.text();
        const environment = admission.environment.text();
        var end: usize = 0;
        for (0..@as(usize, world.compiled.generation) + 1) |generation| {
            try io.checkCancel();
            const start = end;
            while (end < world.compiled.nodes.len and world.compiled.nodes[end].generation == generation) end += 1;
            const missing_is_corrupt = switch (mode) {
                .admit => |completed| std.mem.indexOfScalar(u53, completed, @intCast(generation)) != null,
                .committed => true,
            };
            try world.observe(allocator, io, store, admission.owner, .{
                .run_id = world.run_id,
                .plan_id = world.compiled.plan_id,
                .base_digest = &base,
                .environment_digest = &environment,
                .generation = generation,
            }, world.compiled.nodes[start..end], world.observations[start..end], admission.authority, missing_is_corrupt);
        }
        return world;
    }

    fn init(allocator: Allocator, digest: crypto.Digest, admission: Admission, host: Host) Error!World {
        if (!snapshot_wire.nonEmpty(admission.run_id)) return error.InvalidInput;
        var world: World = .{
            .arena = .init(allocator),
            .compiled = try plan.verify(admission.candidate, allocator, digest),
            .run_id = admission.run_id,
            .environment = admission.environment,
            .host = host,
            .observations = &.{},
        };
        errdefer world.deinit();
        const arena = world.arena.allocator();
        world.run_id = try arena.dupe(u8, admission.run_id);
        world.observations = try arena.alloc(?[]const inputs.Read, world.compiled.nodes.len);
        @memset(world.observations, null);
        try world.names.ensureTotalCapacity(arena, @intCast(world.compiled.nodes.len));
        for (world.compiled.nodes, 0..) |node, index| world.names.putAssumeCapacityNoClobber(node.id, index);
        return world;
    }

    /// A private observation context for the new generation. Previously
    /// admitted pin strings borrow the current World until staging finishes.
    pub fn stage(world: *const World, allocator: Allocator, digest: crypto.Digest, admission: Admission) Error!World {
        var next = try init(allocator, digest, admission, world.host);
        errdefer next.deinit();
        next.pins = try world.pins.clone(allocator);
        return next;
    }

    pub fn captureNewest(world: *World, arena: Allocator, io: Io, authority: ?*const capability.CapabilitySet) Error!inputs.Snapshot {
        return world.capture(arena, io, world.compiled.generation, world.compiled.nodes[plan.generationStart(world.compiled)..], authority);
    }

    pub fn validateNewest(world: *World, allocator: Allocator, io: Io, snapshot: inputs.Snapshot) Error!void {
        const nodes = world.compiled.nodes[plan.generationStart(world.compiled)..];
        var validated = try projection.validate(allocator, io, snapshot, nodes, world.pins, .{ .context = world, .before = writerScopes });
        validated.deinit(allocator);
    }

    pub fn deinit(world: *World) void {
        const gpa = world.arena.child_allocator;
        world.pins.deinit(gpa);
        for (world.retained.items) |*saved| saved.deinit();
        world.retained.deinit(gpa);
        world.compiled.deinit();
        world.arena.deinit();
        world.* = undefined;
    }

    /// Publish this port only while the World remains at its current address.
    pub fn measurements(world: *World) dispatch.MeasuredReads {
        return .{ .context = world, .measure = measure };
    }

    fn observe(
        world: *World,
        allocator: Allocator,
        io: Io,
        store: inputs.Store,
        owner: runs.OwnerId,
        address: inputs.Address,
        nodes: []const plan.PlanNode,
        slots: []?[]const inputs.Read,
        authority: ?*const capability.CapabilitySet,
        missing_is_corrupt: bool,
    ) Error!void {
        const writers: projection.Writers = .{ .context = world, .before = writerScopes };
        var saved = if (try store.get(allocator, null, address, owner)) |existing| existing else fresh: {
            if (missing_is_corrupt) return error.CorruptState;
            var scratch: std.heap.ArenaAllocator = .init(allocator);
            defer scratch.deinit();
            const arena = scratch.allocator();
            const candidate = try world.capture(arena, io, address.generation, nodes, authority);
            var checked = try projection.validate(arena, io, candidate, nodes, world.pins, writers);
            checked.deinit(arena);
            break :fresh try store.record(allocator, address, owner, candidate);
        };
        errdefer saved.deinit();
        var pins = try projection.validate(allocator, io, saved.snapshot, nodes, world.pins, writers);
        errdefer pins.deinit(allocator);
        try world.retained.append(allocator, saved);
        world.pins.deinit(allocator);
        world.pins = pins;
        for (slots, saved.snapshot.nodes) |*slot, node| slot.* = node.reads;
    }

    fn capture(
        world: *World,
        arena: Allocator,
        io: Io,
        generation: u64,
        nodes: []const plan.PlanNode,
        authority: ?*const capability.CapabilitySet,
    ) Error!inputs.Snapshot {
        var unpinned: Paths = .empty;
        const observed = try arena.alloc(inputs.Node, nodes.len);
        for (observed, nodes) |*entry, *node| {
            const scope: Scope = .{ .run_id = world.run_id, .plan_id = world.compiled.plan_id, .node = node, .authority = authority };
            var reads: std.ArrayList(inputs.Read) = .empty;
            const writers = if (node.effects.reads.len != 0) try writerScopes(world, arena, io, node) else &.{};
            for (node.effects.reads) |declaration| {
                try io.checkCancel();
                var singleton: [1]files.Entry = undefined;
                for (declaration.expand(&singleton)) |read| {
                    const measured: []const []const u8 = switch (read) {
                        .path => |path| &.{path},
                        .glob => |glob| try world.host.expand(world.host.context, arena, io, scope, .{ .glob = glob }),
                        .tree_artifact => return error.CorruptState,
                    };
                    var sources: Paths = .empty;
                    for (measured) |path| {
                        try io.checkCancel();
                        if (!files.workspaceRelative(path) or (read == .glob and !try match(arena, read.glob, path)))
                            return error.InvalidBoundary;
                        if (try producerCovers(arena, writers, path)) continue;
                        try sources.put(arena, path, {});
                        if (!world.pins.contains(path)) try unpinned.put(arena, path, {});
                    }
                    try reads.append(arena, .{
                        .entry = if (read == .path) .{ .path = read.path } else .{ .glob = read.glob },
                        .sourcePaths = try orderedPaths(arena, sources),
                    });
                }
            }
            entry.* = .{ .id = node.id, .key = try arena.dupe(u8, &node.key.text()), .reads = reads.items };
        }
        const scope: Scope = .{ .run_id = world.run_id, .plan_id = world.compiled.plan_id, .authority = authority };
        return .{
            .version = 1,
            .generation = generation,
            .nodes = observed,
            .pins = try world.fingerprint(arena, io, scope, unpinned),
        };
    }

    fn fingerprint(world: *const World, arena: Allocator, io: Io, scope: Scope, names: Paths) dispatch.SchedulerError![]const inputs.Pin {
        if (names.count() == 0) return &.{};
        const result = try world.host.fingerprint(world.host.context, arena, io, scope, try orderedPaths(arena, names));
        if (result.len != names.count()) return error.InvalidBoundary;
        var present: Paths = .empty;
        for (result) |pin| {
            try io.checkCancel();
            if (!names.contains(pin.path) or !snapshot_wire.nonEmpty(pin.digest)) return error.InvalidBoundary;
            if ((try present.getOrPut(arena, pin.path)).found_existing) return error.InvalidBoundary;
        }
        return result;
    }

    fn measure(context: ?*anyopaque, arena: Allocator, io: Io, request: dispatch.BoundaryRequest) dispatch.SchedulerError![]const Read {
        const world: *const World = @ptrCast(@alignCast(context orelse return error.InvalidBoundary));
        if (!same(request.execution_id, world.run_id) or
            !same(&request.compiled.digest.hash, &world.compiled.digest.hash) or
            !same(&request.environment_digest.hash, &world.environment.hash)) return error.InvalidBoundary;
        const index = world.names.get(request.step.id) orelse return error.InvalidBoundary;
        const node = &world.compiled.nodes[index];
        if (!same(&node.key.hash, &request.step.key.hash)) return error.InvalidBoundary;
        const expected = world.observations[index] orelse return error.InvalidBoundary;
        if (expected.len == 0) return &.{};
        const scope: Scope = .{ .run_id = world.run_id, .plan_id = world.compiled.plan_id, .node = node, .authority = request.authority };
        const writers = writerScopes(world, arena, io, node) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.Canceled => return error.Canceled,
            error.CorruptState => return error.InvalidBoundary,
        };
        var reads: projection.Pins = .empty;
        var produced: Paths = .empty;
        for (expected) |observation| {
            try io.checkCancel();
            for (observation.sourcePaths) |path| try reads.put(arena, path, world.pins.get(path) orelse return error.InvalidBoundary);
            switch (observation.entry) {
                .path => |path| if (observation.sourcePaths.len == 0) try produced.put(arena, path, {}),
                .glob => |glob| try world.producedMatches(arena, io, scope, writers, glob, &produced),
            }
        }
        for (try world.fingerprint(arena, io, scope, produced)) |pin| try reads.put(arena, pin.path, pin.digest);
        const result = try arena.alloc(Read, reads.count());
        var iterator = reads.iterator();
        var written: usize = 0;
        while (iterator.next()) |item| : (written += 1) {
            result[written] = .{
                .path = try arena.dupe(u8, item.key_ptr.*),
                .digest = try arena.dupe(u8, item.value_ptr.*),
            };
        }
        std.mem.sortUnstable(Read, result, {}, readOrder);
        return result;
    }

    fn producedMatches(world: *const World, arena: Allocator, io: Io, scope: Scope, writers: []const files.Entry, glob: files.Glob, paths: *Paths) dispatch.SchedulerError!void {
        for (writers) |writer| {
            try io.checkCancel();
            const expand: Host.Expansion = switch (writer) {
                .path => |path| {
                    const alias = observed_path.overlapsPath(arena, .{ .glob = glob }, path) catch |err| return pathError(err);
                    if (alias and try world.host.is_file(world.host.context, io, scope, path)) try paths.put(arena, path, {});
                    continue;
                },
                .glob => |scope_glob| .{ .glob = scope_glob },
                .tree_artifact => |tree| .{ .tree = tree },
            };
            for (try world.host.expand(world.host.context, arena, io, scope, expand)) |path| {
                try io.checkCancel();
                const inside = observed_path.contains(arena, writer, path) catch |err| return pathError(err);
                if (!files.workspaceRelative(path) or !inside) return error.InvalidBoundary;
                if (try match(arena, glob, path)) try paths.put(arena, path, {});
            }
        }
    }

    fn writerScopes(context: ?*const anyopaque, arena: Allocator, io: Io, node: *const plan.PlanNode) projection.Error![]const files.Entry {
        const world: *const World = @ptrCast(@alignCast(context orelse return error.CorruptState));
        const seen = try arena.alloc(bool, world.compiled.nodes.len);
        @memset(seen, false);
        const origin = world.names.get(node.id) orelse return error.CorruptState;
        seen[origin] = true;
        var pending: std.ArrayList(usize) = .empty;
        try pending.append(arena, origin);
        var entries: std.ArrayList(files.Entry) = .empty;
        while (pending.pop()) |index| {
            try io.checkCancel();
            const predecessor = &world.compiled.nodes[index];
            for (predecessor.depends_on) |id| {
                const parent = world.names.get(id) orelse return error.CorruptState;
                if (seen[parent]) continue;
                seen[parent] = true;
                try pending.append(arena, parent);
            }
            if (index == origin) continue;
            for (predecessor.effects.writes) |declaration| {
                var singleton: [1]files.Entry = undefined;
                try entries.appendSlice(arena, declaration.expand(&singleton));
            }
            for (predecessor.effects.removes orelse &.{}) |path| try entries.append(arena, .{ .path = path });
        }
        return entries.items;
    }
};

fn producerCovers(arena: Allocator, writers: []const files.Entry, path: []const u8) dispatch.SchedulerError!bool {
    for (writers) |writer| {
        if (observed_path.overlapsPath(arena, writer, path) catch |err| return pathError(err)) return true;
    }
    return false;
}

fn match(arena: Allocator, glob: files.Glob, path: []const u8) dispatch.SchedulerError!bool {
    return observed_path.matchesGlob(arena, glob, path) catch |err| return pathError(err);
}

fn pathError(err: observed_path.Error) dispatch.SchedulerError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidText => error.InvalidBoundary,
    };
}

fn orderedPaths(arena: Allocator, paths: Paths) Allocator.Error![]const []const u8 {
    const ordered = try arena.alloc([]const u8, paths.count());
    var cursor = paths.keyIterator();
    var index: usize = 0;
    while (cursor.next()) |path| : (index += 1) ordered[index] = path.*;
    std.mem.sortUnstable([]const u8, ordered, {}, pathOrder);
    return ordered;
}

fn pathOrder(_: void, left: []const u8, right: []const u8) bool {
    return canonical.utf16LessThan(left, right);
}

fn readOrder(_: void, left: Read, right: Read) bool {
    return canonical.utf16LessThan(left.path, right.path);
}

fn same(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}
