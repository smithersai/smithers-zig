//! Durable admission and terminal evidence for one supervised engine root.
const std = @import("std");
const crypto = @import("../crypto.zig");
const journal = @import("../journal.zig");
const runs = @import("../run_store.zig");
const bridge = @import("engine_projection.zig");
const model = @import("model.zig");
const fields = @import("action_fact_wire.zig");

const Io = std.Io;
const Allocator = std.mem.Allocator;
pub const Error = journal.JournalError;
pub const testing = @import("engine_supervisor_conformance.zig");
pub const sql = @import("engine_supervisor_sql.zig");
pub const started_event = "control.engine.projection-started";
pub const settled_event = "control.engine.projection-settled";
const marker_page_size = 256;
const max_marker_pages = 256;

pub const ControlRoot = struct {
    run_id: []const u8,
    plan_id: ?[]const u8,
};

/// Reads the host's authorized, committed Control summary for exactly one ID.
pub const ControlCatalog = struct {
    context: ?*const anyopaque,
    find: *const fn (?*const anyopaque, Allocator, Io, []const u8) Error!?ControlRoot,
};

pub const NativeRoot = struct {
    run_id: []const u8,
    plan_id: []const u8,
    generation: bridge.Generation,
    status: runs.RunStatus,
    tail: ?journal.Seq,
    has_parent: bool,
    has_descendants: bool,
    has_lineage: bool,

    fn isLeaf(root: NativeRoot) bool {
        return !root.has_descendants and !root.has_lineage;
    }
};

/// One committed native snapshot establishes wrapper identity, generation, and
/// root membership together. Its source must represent the same engine store.
pub const NativeCatalog = struct {
    context: ?*const anyopaque,
    find: *const fn (?*const anyopaque, Allocator, Io, []const u8) Error!?NativeRoot,
};

pub const Options = struct {
    run_id: []const u8,
    /// The host authorizes this partition and attests independent Control and
    /// engine journal custody before any read or durable sentinel.
    custody: bridge.RootAuthority,
    control: ControlCatalog,
    native: NativeCatalog,
    source: bridge.Source,
    destination: bridge.Destination,
    control_history: bridge.Source,
    digest: crypto.Digest,
    on_record: ?bridge.OnRecord = null,
};

pub const Budgets = struct {
    source_pages: usize = 16,
    marker_pages: usize = 16,
};

pub const Ready = struct {
    generation: bridge.Generation,
    marker_sequence: journal.Seq,
};

pub const Outcome = union(enum) {
    control_missing,
    native_missing,
    requires_graph,
    pending: Pending,
    settled: Ready,
};

pub const Pending = enum { native_active, source_budget, changed, marker_budget };

const Probe = union(enum) {
    control_missing,
    native_missing,
    requires_graph,
    ready: NativeRoot,
};

const MarkerSearch = union(enum) { found: journal.Seq, absent, limited };
const MarkerPage = struct { generation: bridge.Generation, after: journal.Seq };

pub const Observer = struct {
    allocator: Allocator,
    options: Options,
    projector: bridge.Projector,
    mutex: Io.Mutex = .init,
    marker_page: ?MarkerPage = null,

    /// Initializes an observer in its final location. The projector's
    /// authority callback borrows the observer until deinit.
    pub fn init(observer: *Observer, allocator: Allocator, options: Options) Error!void {
        _ = try model.identifierLength(options.run_id);
        const run_id = try allocator.dupe(u8, options.run_id);
        errdefer allocator.free(run_id);
        var owned = options;
        owned.run_id = run_id;
        const projector = try bridge.Projector.init(allocator, .{
            .scope = .{ .control_run_id = run_id, .execution_id = run_id },
            .authority = .{ .context = observer, .verify = authorizeBridge },
            .source = options.source,
            .destination = options.destination,
            .digest = options.digest,
            .on_record = options.on_record,
        });
        observer.* = .{ .allocator = allocator, .options = owned, .projector = projector };
    }

    pub fn deinit(observer: *Observer) void {
        observer.projector.deinit();
        observer.allocator.free(observer.options.run_id);
        observer.* = undefined;
    }

    /// Call only outside the native handler and every write transaction that
    /// the observer needs. A pending outcome makes no terminal readiness claim.
    pub fn tick(observer: *Observer, io: Io, budgets: Budgets) Error!Outcome {
        if (budgets.source_pages == 0 or budgets.source_pages > bridge.max_pages_per_pass or
            budgets.marker_pages == 0 or budgets.marker_pages > max_marker_pages) return error.InvalidEvent;
        try observer.mutex.lock(io);
        defer observer.mutex.unlock(io);

        var arena: std.heap.ArenaAllocator = .init(observer.allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        const root = switch (try observer.probe(scratch, io)) {
            .control_missing => return .control_missing,
            .native_missing => return .native_missing,
            .requires_graph => return .requires_graph,
            .ready => |value| value,
        };

        if (runs.terminal(root.status)) {
            const recovered = try observer.settledMarker(io, root.generation, budgets.marker_pages);
            switch (recovered) {
                .limited => return .{ .pending = .marker_budget },
                .found => |seq| return observer.confirm(scratch, io, root, seq),
                .absent => {},
            }
        }

        _ = try observer.mark(scratch, io, root.generation, started_event);
        const pass = try observer.projector.catchUp(io, budgets.source_pages);
        if (pass.status != .drained) return .{ .pending = .source_budget };
        const before = switch (try observer.probe(scratch, io)) {
            .requires_graph => return .requires_graph,
            .control_missing, .native_missing => return .{ .pending = .changed },
            .ready => |value| value,
        };
        if (!root.generation.eql(before.generation) or !same(root.plan_id, before.plan_id)) return .{ .pending = .changed };
        if (!runs.terminal(before.status)) return .{ .pending = .native_active };

        // The engine commits its result after returning from the registered
        // handler. Seeing a terminal row calls for a fresh committed drain.
        const drained = try observer.projector.catchUp(io, budgets.source_pages);
        if (drained.status != .drained) return .{ .pending = .source_budget };
        const after = switch (try observer.probe(scratch, io)) {
            .requires_graph => return .requires_graph,
            .control_missing, .native_missing => return .{ .pending = .changed },
            .ready => |value| value,
        };
        if (!sameTerminal(before, after)) return .{ .pending = .changed };
        const position = drained.position orelse return error.ProjectionFailed;
        if (!position.generation.eql(after.generation) or position.sequence != after.tail)
            return .{ .pending = .changed };
        const sequence = try observer.mark(scratch, io, after.generation, settled_event);
        return observer.confirm(scratch, io, after, sequence);
    }

    fn confirm(observer: *Observer, arena: Allocator, io: Io, expected: NativeRoot, sequence: journal.Seq) Error!Outcome {
        const observed = switch (try observer.probe(arena, io)) {
            .requires_graph => return .requires_graph,
            .control_missing, .native_missing => return .{ .pending = .changed },
            .ready => |root| root,
        };
        if (!sameTerminal(expected, observed)) return .{ .pending = .changed };
        return .{ .settled = .{ .generation = observed.generation, .marker_sequence = sequence } };
    }

    fn authorizeBridge(context: ?*const anyopaque, arena: Allocator, io: Io, scope: bridge.Binding) Error!bool {
        const observer: *const Observer = @ptrCast(@alignCast(context orelse return error.FenceLost));
        if (!same(scope.control_run_id, observer.options.run_id) or !same(scope.execution_id, observer.options.run_id)) return false;
        return (try observer.probe(arena, io)) == .ready;
    }

    fn probe(observer: *const Observer, arena: Allocator, io: Io) Error!Probe {
        const options = observer.options;
        const run = options.run_id;
        try io.checkCancel();
        if (!try options.custody.verify(options.custody.context, arena, io, .{
            .control_run_id = run,
            .execution_id = run,
        })) return error.FenceLost;
        const control = (try options.control.find(options.control.context, arena, io, run)) orelse return .control_missing;
        if (!same(run, control.run_id)) return error.DecodeFailed;
        const native = (try options.native.find(options.native.context, arena, io, run)) orelse return .native_missing;
        const plan = control.plan_id orelse return error.DecodeFailed;
        _ = model.identifierLength(plan) catch return error.DecodeFailed;
        if (!same(run, native.run_id) or native.has_parent or !same(plan, native.plan_id))
            return error.DecodeFailed;
        try native.generation.validate();
        if (native.tail) |tail| if (tail > journal.max_sequence) return error.DecodeFailed;
        return if (native.isLeaf()) .{ .ready = native } else .requires_graph;
    }

    fn settledMarker(observer: *Observer, io: Io, generation: bridge.Generation, budget: usize) Error!MarkerSearch {
        var id_arena: std.heap.ArenaAllocator = .init(observer.allocator);
        defer id_arena.deinit();
        const options = observer.options;
        const producer = try markerProducer(id_arena.allocator(), options.digest, options.run_id, generation.value, settled_event);
        var after: ?journal.Seq = if (observer.marker_page) |cursor|
            if (cursor.generation.eql(generation)) cursor.after else null
        else
            null;
        observer.marker_page = null;
        for (0..budget) |_| {
            try io.checkCancel();
            var detail: journal.ErrorDetail = .{};
            var page = try options.control_history.entries(options.control_history.context, observer.allocator, io, .{
                .run_id = options.run_id,
                .after = after,
                .event_types = &.{settled_event},
                .limit = marker_page_size,
            }, &detail);
            defer page.deinit();
            if (page.entries.len > marker_page_size or (page.has_more and page.entries.len == 0)) return error.DecodeFailed;
            for (page.entries) |entry| {
                if (!same(entry.run_id, options.run_id) or !same(entry.event_type, settled_event) or
                    entry.seq > journal.max_sequence or (after != null and entry.seq <= after.?)) return error.DecodeFailed;
                after = entry.seq;
                if (entry.source_seq != 0 or !same(entry.source_id, producer)) continue;
                if (try observer.validMarker(entry, generation.value)) return .{ .found = entry.seq };
            }
            if (!page.has_more) return .absent;
        }
        observer.marker_page = .{ .generation = generation, .after = after orelse return error.DecodeFailed };
        return .limited;
    }

    fn validMarker(observer: *const Observer, entry: journal.Entry, generation: u53) Error!bool {
        const Marker = struct { version: u32, executionId: []const u8, generation: u53 };
        if (entry.payload_json.len > 4096) return false;
        const parsed = std.json.parseFromSlice(Marker, observer.allocator, entry.payload_json, .{
            .ignore_unknown_fields = true,
        }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return false,
        };
        defer parsed.deinit();
        const marker = parsed.value;
        return marker.version == 1 and marker.generation == generation and same(marker.executionId, observer.options.run_id);
    }

    fn mark(observer: *Observer, arena: Allocator, io: Io, generation: bridge.Generation, kind: []const u8) Error!journal.Seq {
        const options = observer.options;
        const input: journal.Input = .{
            .run_id = options.run_id,
            .source_id = try markerProducer(arena, options.digest, options.run_id, generation.value, kind),
            .source_seq = 0,
            .event_type = kind,
            .payload = try fields.record(arena, &.{
                .{ "version", fields.natural(1) },
                .{ "executionId", fields.text(options.run_id) },
                .{ "generation", fields.natural(generation.value) },
            }),
        };
        const destination = options.destination;
        const receipt = try destination.append(destination.context, observer.allocator, io, input);
        const coordinates = switch (receipt) {
            .accepted => |result| result,
            .duplicate => |prior| duplicate: {
                if (prior.status != .committed) return error.ProjectionFailed;
                break :duplicate journal.Accepted{ .seq = prior.seq, .source_seq = prior.source_seq };
            },
        };
        if (coordinates.source_seq != 0 or coordinates.seq > journal.max_sequence) return error.ProjectionFailed;
        return coordinates.seq;
    }
};

fn markerProducer(arena: Allocator, digest: crypto.Digest, id: []const u8, generation: u53, kind: []const u8) Error![]const u8 {
    const bytes = try std.json.Stringify.valueAlloc(arena, .{ id, generation, kind }, .{});
    defer arena.free(bytes);
    const hash = digest.digest(bytes) catch return error.SinkFailed;
    return std.fmt.allocPrint(arena, "engine-observation:{s}", .{&hash});
}

fn sameTerminal(expected: NativeRoot, actual: NativeRoot) bool {
    return expected.generation.eql(actual.generation) and expected.tail == actual.tail and actual.status == expected.status and
        runs.terminal(actual.status) and same(expected.plan_id, actual.plan_id);
}

fn same(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}
