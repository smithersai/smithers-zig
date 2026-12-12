//! Scoped host for native graph projection and generation-qualified readiness.
const std = @import("std");
const bridge = @import("engine_projection.zig");
const projection = @import("engine_projection_graph.zig");
const evidence = @import("engine_supervisor_evidence.zig");
const journal = @import("model.zig");
const runs = @import("../run_store.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
pub const Error = evidence.Error || error{AlreadyFollowing};
pub const testing = @import("engine_supervisor_graph_conformance.zig");

pub const Options = struct {
    root: evidence.Root,
    catalog: projection.Catalog,
    source: bridge.Source,
    markers: evidence.Store,
    on_record: ?bridge.OnRecord = null,
    limits: projection.Limits = .{},
    page_size: usize = bridge.page_size,
    source_pages: usize = 16,
    marker_pages: usize = 16,
    recheck_ms: u32 = 1000,
};

pub const Settled = struct {
    proof: projection.Proof,
    marker_sequence: journal.Seq,
};

pub const Tick = union(enum) {
    closed,
    control_missing,
    native_missing,
    pending,
    root_ready: bridge.Cutoff,
    settled: Settled,
};

pub const CallScope = enum { outside, control_transaction, native_handler };
pub const Wait = union(enum) { ready: bridge.Cutoff, closed, ended, timed_out, bypassed };

pub const ExecutionRead = struct {
    context: ?*const anyopaque,
    read: *const fn (?*const anyopaque, Io, []const u8) Error!?runs.RunStatus,
};

pub const Observation = struct { status: ?runs.RunStatus, ordering: ?Wait = null };

const Ready = struct {
    cutoff: bridge.Cutoff,
    plan_digest: [64]u8,
    graph_digest: [64]u8,
    marker_sequence: journal.Seq,
    settled: bool,

    fn eql(left: Ready, right: Ready) bool {
        return left.cutoff.generation.eql(right.cutoff.generation) and left.cutoff.through == right.cutoff.through and
            left.marker_sequence == right.marker_sequence and left.settled == right.settled and
            std.crypto.timing_safe.eql([64]u8, left.plan_digest, right.plan_digest) and
            std.crypto.timing_safe.eql([64]u8, left.graph_digest, right.graph_digest);
    }
};

const Start = struct { generation: bridge.Generation, sequence: journal.Seq };

pub const Host = struct {
    allocator: Allocator,
    options: Options,
    projector: projection.Projector,
    tick_mutex: Io.Mutex = .init,
    state_mutex: Io.Mutex = .init,
    changed: Io.Condition = .init,
    ready: ?Ready = null,
    revision: u64 = 0,
    following: bool = false,
    ended: bool = false,
    closed: bool = false,
    started: ?Start = null,
    marker_cursor: ?evidence.Cursor = null,

    /// Initializes in the caller's final storage. The host owns a projection,
    /// while the caller's scope owns and joins run, tick, and read operations.
    pub fn init(host: *Host, allocator: Allocator, options: Options) Error!void {
        _ = try journal.identifierLength(options.root.run_id);
        if (options.source_pages == 0 or options.source_pages > bridge.max_pages_per_pass or
            options.marker_pages == 0 or options.marker_pages > evidence.max_marker_pages or
            options.recheck_ms == 0) return error.InvalidEvent;
        const id = try allocator.dupe(u8, options.root.run_id);
        errdefer allocator.free(id);
        var owned = options;
        owned.root.run_id = id;
        const projector = try projection.Projector.init(allocator, .{
            .scope = .{ .control_run_id = id, .execution_id = id },
            .authority = .{ .context = host, .verify = authorizeGraph },
            .catalog = options.catalog,
            .source = options.source,
            .destination = options.markers.destination,
            .digest = options.markers.digest,
            .on_record = options.on_record,
            .limits = options.limits,
            .page_size = options.page_size,
        });
        host.* = .{ .allocator = allocator, .options = owned, .projector = projector };
    }

    /// Call after closing and joining all borrowed operations.
    pub fn deinit(host: *Host) void {
        host.projector.deinit();
        host.allocator.free(host.options.root.run_id);
        host.* = undefined;
    }

    pub fn close(host: *Host, io: Io) void {
        host.state_mutex.lockUncancelable(io);
        defer host.state_mutex.unlock(io);
        host.closed = true;
        host.ready = null;
        host.signalLocked(io);
    }

    /// A notification only shortens the wait. Each pass still reads committed
    /// native state and allows a timed recheck when hints are lost.
    pub fn notify(host: *Host, io: Io) void {
        host.state_mutex.lockUncancelable(io);
        defer host.state_mutex.unlock(io);
        host.signalLocked(io);
    }

    /// Follows from a task owned by the host's scope. A ready root can release
    /// its Control reader while this task follows its detached descendants.
    pub fn run(host: *Host, io: Io) Error!Tick {
        if (!try host.beginFollowing(io)) return .closed;
        defer host.endFollowing(io);
        while (true) {
            const revision = (try host.view(io)).revision;
            const outcome = try host.tick(io);
            if (outcome == .settled or outcome == .closed or outcome == .control_missing) return outcome;
            _ = try host.waitChange(io, revision, .{ .duration = .{
                .raw = .fromMilliseconds(host.options.recheck_ms),
                .clock = .awake,
            } });
        }
    }

    pub fn tick(host: *Host, io: Io) Error!Tick {
        try host.tick_mutex.lock(io);
        defer host.tick_mutex.unlock(io);
        if ((try host.view(io)).closed) return .closed;

        var arena: std.heap.ArenaAllocator = .init(host.allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        const root = switch (try host.options.root.probe(scratch, io)) {
            .control_missing => {
                _ = host.remember(io, null);
                return .control_missing;
            },
            .native_missing => {
                _ = host.remember(io, null);
                return .native_missing;
            },
            .ready => |value| value,
        };
        const plan_digest = try host.planDigest(root.plan_id);
        if ((try host.view(io)).ready) |ready| {
            if (!root.atTerminalCutoff(ready.cutoff) or !std.crypto.timing_safe.eql([64]u8, plan_digest, ready.plan_digest))
                _ = host.remember(io, null);
        }

        if (runs.terminal(root.status)) {
            if (try host.projector.terminalCandidate(io)) |candidate| {
                if (!root.atTerminalCutoff(candidate.root)) return .pending;
                const marker = host.settlement(candidate);
                const match = try host.options.markers.scan(host.allocator, io, marker, host.options.marker_pages, &host.marker_cursor);
                switch (match) {
                    .limited => return .pending,
                    .found => |seq| return host.confirmSettlement(io, root, candidate, seq),
                    .absent => {},
                }
            }
        }

        if (host.started == null or !host.started.?.generation.eql(root.generation)) {
            if ((try host.view(io)).closed) return .closed;
            const sequence = try host.options.markers.mark(host.allocator, io, host.startMarker(root.generation));
            host.started = .{ .generation = root.generation, .sequence = sequence };
        }
        const result = try host.projector.catchUp(io, host.options.source_pages);
        const cutoff = result.root_ready orelse return .pending;
        if (!root.generation.eql(cutoff.generation)) return .pending;
        if (result.final_proof) |proof| {
            if (!try host.validSettlement(io, root, proof)) return .pending;
            const sequence = try host.options.markers.mark(host.allocator, io, host.settlement(proof));
            return host.confirmSettlement(io, root, proof, sequence);
        }

        // Detached descendants may continue. The root's copied result and the
        // already committed start sentinel are sufficient for this narrower hold.
        const start = host.started.?;
        const authority = result.root_authority orelse return error.ProjectionFailed;
        if (!try host.options.markers.readExact(host.allocator, io, host.startMarker(start.generation), start.sequence))
            return error.ProjectionFailed;
        if (!try host.verifyRoot(io, root, cutoff)) return .pending;
        if (!try host.projector.confirmRoot(io, cutoff, authority)) return .pending;
        if (!host.remember(io, .{
            .cutoff = cutoff,
            .plan_digest = plan_digest,
            .graph_digest = authority,
            .marker_sequence = start.sequence,
            .settled = false,
        })) return .closed;
        return .{ .root_ready = cutoff };
    }

    /// Uses one deadline across any number of native rewinds and ready-state
    /// replacements. Mutation reads and engine handlers cannot await this hold.
    pub fn awaitRoot(host: *Host, io: Io, scope: CallScope, timeout: Io.Timeout) Error!Wait {
        if (scope != .outside) return .bypassed;
        const deadline = timeout.toDeadline(io);
        while (true) {
            const before = try host.view(io);
            if (before.closed) return .closed;
            if (before.ready) |ready| {
                var arena: std.heap.ArenaAllocator = .init(host.allocator);
                defer arena.deinit();
                const latest = try host.options.root.probe(arena.allocator(), io);
                if (latest == .ready and latest.ready.atTerminalCutoff(ready.cutoff) and
                    std.crypto.timing_safe.eql([64]u8, try host.planDigest(latest.ready.plan_id), ready.plan_digest) and
                    try host.verifyReady(io, ready))
                {
                    const after = try host.view(io);
                    if (after.closed) return .closed;
                    if (after.ready != null and after.ready.?.eql(ready)) return .{ .ready = ready.cutoff };
                }
            }
            if (before.ended) return .ended;
            if (deadline.toDurationFromNow(io)) |remaining| {
                if (remaining.raw.nanoseconds <= 0) return .timed_out;
            }
            if (!try host.waitChange(io, before.revision, deadline)) return .timed_out;
        }
    }

    /// The refreshed observation can differ after waiting, including return
    /// to running under another native generation. The caller sees the wait
    /// outcome separately from the stored status.
    pub fn readExecution(host: *Host, io: Io, scope: CallScope, timeout: Io.Timeout, reader: ExecutionRead) Error!Observation {
        const id = host.options.root.run_id;
        const first = try reader.read(reader.context, io, id);
        if (first == null or !runs.terminal(first.?)) return .{ .status = first };
        if (scope != .outside) return .{ .status = first, .ordering = .bypassed };
        const ordering = try host.awaitRoot(io, scope, timeout);
        return .{ .status = try reader.read(reader.context, io, id), .ordering = ordering };
    }

    fn confirmSettlement(host: *Host, io: Io, root: evidence.NativeRoot, proof: projection.Proof, sequence: journal.Seq) Error!Tick {
        if (!try host.options.markers.readExact(host.allocator, io, host.settlement(proof), sequence)) return error.ProjectionFailed;
        if (!try host.validSettlement(io, root, proof)) return .pending;
        const ready: Ready = .{
            .cutoff = proof.root,
            .plan_digest = try host.planDigest(root.plan_id),
            .graph_digest = proof.digest,
            .marker_sequence = sequence,
            .settled = true,
        };
        if (!host.remember(io, ready)) return .closed;
        return .{ .settled = .{ .proof = proof, .marker_sequence = sequence } };
    }

    fn verifyReady(host: *Host, io: Io, ready: Ready) Error!bool {
        const proof: projection.Proof = .{ .root = ready.cutoff, .digest = ready.graph_digest };
        const marker = if (ready.settled) host.settlement(proof) else host.startMarker(ready.cutoff.generation);
        if (!try host.options.markers.readExact(host.allocator, io, marker, ready.marker_sequence)) return false;
        return if (ready.settled) host.projector.confirmProof(io, proof) else host.projector.confirmRoot(io, ready.cutoff, ready.graph_digest);
    }

    fn validSettlement(host: *Host, io: Io, root: evidence.NativeRoot, proof: projection.Proof) Error!bool {
        if (!try host.verifyRoot(io, root, proof.root)) return false;
        return host.projector.confirmProof(io, proof);
    }

    fn verifyRoot(host: *Host, io: Io, before: evidence.NativeRoot, cutoff: bridge.Cutoff) Error!bool {
        if ((try host.view(io)).closed) return false;
        var arena: std.heap.ArenaAllocator = .init(host.allocator);
        defer arena.deinit();
        const latest = try host.options.root.probe(arena.allocator(), io);
        return latest == .ready and latest.ready.atTerminalCutoff(cutoff) and same(before.plan_id, latest.ready.plan_id);
    }

    fn authorizeGraph(context: ?*const anyopaque, arena: Allocator, io: Io, scope: bridge.Binding) bridge.Error!bool {
        const host: *Host = @ptrCast(@alignCast(@constCast(context orelse return false)));
        const id = host.options.root.run_id;
        if (!same(scope.control_run_id, id) or !same(scope.execution_id, id) or (try host.view(io)).closed)
            return false;
        return (try host.options.root.probe(arena, io)) == .ready;
    }

    fn startMarker(host: *const Host, generation: bridge.Generation) evidence.Marker {
        return .{ .run_id = host.options.root.run_id, .generation = generation, .kind = .started };
    }

    fn settlement(host: *const Host, proof: projection.Proof) evidence.Marker {
        return .{ .run_id = host.options.root.run_id, .generation = proof.root.generation, .kind = .settled, .graph_digest = proof.digest };
    }

    fn planDigest(host: *const Host, text: []const u8) Error![64]u8 {
        return host.options.markers.digest.digest(text) catch error.SinkFailed;
    }

    const Status = struct { revision: u64, ready: ?Ready, closed: bool, ended: bool };

    fn view(host: *Host, io: Io) Io.Cancelable!Status {
        try host.state_mutex.lock(io);
        defer host.state_mutex.unlock(io);
        return .{ .revision = host.revision, .ready = host.ready, .closed = host.closed, .ended = host.ended };
    }

    fn waitChange(host: *Host, io: Io, revision: u64, timeout: Io.Timeout) Io.Cancelable!bool {
        const deadline = timeout.toDeadline(io);
        try host.state_mutex.lock(io);
        defer host.state_mutex.unlock(io);
        while (!host.closed and host.revision == revision) {
            host.changed.waitTimeout(io, &host.state_mutex, deadline) catch |err| switch (err) {
                error.Timeout => return false,
                error.Canceled => return error.Canceled,
            };
        }
        return true;
    }

    fn remember(host: *Host, io: Io, ready: ?Ready) bool {
        host.state_mutex.lockUncancelable(io);
        defer host.state_mutex.unlock(io);
        if (host.closed) return false;
        if (host.ready) |held| {
            if (ready != null and held.eql(ready.?)) return true;
        } else if (ready == null) return true;
        host.ready = ready;
        host.signalLocked(io);
        return true;
    }

    fn signalLocked(host: *Host, io: Io) void {
        host.revision +%= 1;
        host.changed.broadcast(io);
    }

    fn beginFollowing(host: *Host, io: Io) Error!bool {
        try host.state_mutex.lock(io);
        defer host.state_mutex.unlock(io);
        if (host.closed) return false;
        if (host.following) return error.AlreadyFollowing;
        host.following = true;
        host.ended = false;
        host.signalLocked(io);
        return true;
    }

    fn endFollowing(host: *Host, io: Io) void {
        host.state_mutex.lockUncancelable(io);
        defer host.state_mutex.unlock(io);
        host.following = false;
        host.ended = true;
        host.signalLocked(io);
    }
};

fn same(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}
