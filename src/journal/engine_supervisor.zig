//! Durable admission and terminal evidence for one supervised engine root.
const std = @import("std");
const crypto = @import("../crypto.zig");
const journal = @import("../journal.zig");
const runs = @import("../run_store.zig");
const bridge = @import("engine_projection.zig");
const model = @import("model.zig");
const evidence = @import("engine_supervisor_evidence.zig");

const Io = std.Io;
const Allocator = std.mem.Allocator;
pub const Error = journal.JournalError;
pub const testing = @import("engine_supervisor_conformance.zig");
pub const sql = @import("engine_supervisor_sql.zig");
pub const started_event = evidence.started_event;
pub const settled_event = evidence.settled_event;
pub const ControlRoot = evidence.ControlRoot;
pub const ControlCatalog = evidence.ControlCatalog;
pub const NativeRoot = evidence.NativeRoot;
pub const NativeCatalog = evidence.NativeCatalog;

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

pub const Observer = struct {
    allocator: Allocator,
    options: Options,
    projector: bridge.Projector,
    mutex: Io.Mutex = .init,
    marker_page: ?evidence.Cursor = null,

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
            budgets.marker_pages == 0 or budgets.marker_pages > evidence.max_marker_pages) return error.InvalidEvent;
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
            const recovered = try observer.markers().scan(observer.allocator, io, .{
                .run_id = observer.options.run_id,
                .generation = root.generation,
                .kind = .settled,
            }, budgets.marker_pages, &observer.marker_page);
            switch (recovered) {
                .limited => return .{ .pending = .marker_budget },
                .found => |seq| return observer.confirm(scratch, io, root, seq),
                .absent => {},
            }
        }

        _ = try observer.markers().mark(observer.allocator, io, .{
            .run_id = observer.options.run_id,
            .generation = root.generation,
            .kind = .started,
        });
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
        if (!before.sameTerminal(after)) return .{ .pending = .changed };
        const position = drained.position orelse return error.ProjectionFailed;
        if (!position.generation.eql(after.generation) or position.sequence != after.tail)
            return .{ .pending = .changed };
        const sequence = try observer.markers().mark(observer.allocator, io, .{
            .run_id = observer.options.run_id,
            .generation = after.generation,
            .kind = .settled,
        });
        return observer.confirm(scratch, io, after, sequence);
    }

    fn confirm(observer: *Observer, arena: Allocator, io: Io, expected: NativeRoot, sequence: journal.Seq) Error!Outcome {
        const observed = switch (try observer.probe(arena, io)) {
            .requires_graph => return .requires_graph,
            .control_missing, .native_missing => return .{ .pending = .changed },
            .ready => |root| root,
        };
        if (!expected.sameTerminal(observed)) return .{ .pending = .changed };
        return .{ .settled = .{ .generation = observed.generation, .marker_sequence = sequence } };
    }

    fn authorizeBridge(context: ?*const anyopaque, arena: Allocator, io: Io, scope: bridge.Binding) Error!bool {
        const observer: *const Observer = @ptrCast(@alignCast(context orelse return error.FenceLost));
        if (!same(scope.control_run_id, observer.options.run_id) or !same(scope.execution_id, observer.options.run_id)) return false;
        return (try observer.probe(arena, io)) == .ready;
    }

    fn probe(observer: *const Observer, arena: Allocator, io: Io) Error!Probe {
        const options = observer.options;
        const root: evidence.Root = .{
            .run_id = options.run_id,
            .custody = options.custody,
            .control = options.control,
            .native = options.native,
        };
        return switch (try root.probe(arena, io)) {
            .control_missing => .control_missing,
            .native_missing => .native_missing,
            .ready => |native| if (native.isLeaf()) .{ .ready = native } else .requires_graph,
        };
    }

    fn markers(observer: *const Observer) evidence.Store {
        const options = observer.options;
        return .{ .history = options.control_history, .destination = options.destination, .digest = options.digest };
    }
};

fn same(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}
