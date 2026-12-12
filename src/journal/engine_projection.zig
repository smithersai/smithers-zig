//! Bounded committed catch-up for an authorized native engine root.
const std = @import("std");
const crypto = @import("../crypto.zig");
const journal = @import("../journal.zig");
const model = @import("model.zig");
const wire = @import("engine_projection_wire.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
pub const Error = journal.JournalError;
pub const Binding = wire.Binding;
pub const Generation = wire.Generation;
pub const bound_event = wire.bound_event;
pub const copied_event = wire.copied_event;
pub const gap_event = wire.gap_event;
pub const page_size = 256;
pub const max_pages_per_pass = 256;
pub const sql = @import("engine_projection_sql.zig");
pub const testing = @import("engine_projection_conformance.zig");

/// The host attests exactly one destination and its committed engine root.
/// In particular, source reads and destination writes have separate custody.
pub const RootAuthority = struct {
    context: ?*const anyopaque,
    verify: *const fn (?*const anyopaque, Allocator, Io, Binding) Error!bool,
};

pub const Source = struct {
    context: ?*const anyopaque,
    /// A legacy source may explicitly attest that it cannot rewind. A mutable
    /// archive supplies the generation and truncation boundary on every read.
    generations: union(enum) {
        unrewindable,
        versioned: *const fn (?*const anyopaque, Io, []const u8) Error!Generation,
    },
    /// The returned page owns its events and comes from a committed snapshot.
    entries: *const fn (?*const anyopaque, Allocator, Io, journal.EntriesOptions, *journal.ErrorDetail) Error!journal.EntriesPage,
    max_entry_bytes: usize = model.default_max_entry_bytes,

    fn generation(source: Source, io: Io, id: []const u8) Error!Generation {
        const current: Generation = switch (source.generations) {
            .unrewindable => .{},
            .versioned => |lookup| try lookup(source.context, io, id),
        };
        try current.validate();
        return current;
    }
};

pub const Destination = struct {
    context: ?*const anyopaque,
    /// Only a durable or already committed receipt may settle this write.
    append: *const fn (?*const anyopaque, Allocator, Io, journal.Input) Error!journal.DurableReceipt,
};

/// A repeatable trusted host hook. It may be re-run after any lost receipt.
pub const OnRecord = struct {
    context: ?*const anyopaque,
    observe: *const fn (?*const anyopaque, Io, journal.Entry, Generation) Io.Cancelable!void,
};

pub const Options = struct {
    scope: Binding,
    authority: RootAuthority,
    source: Source,
    destination: Destination,
    digest: crypto.Digest,
    on_record: ?OnRecord = null,
    limit: usize = page_size,
    /// A graph owner supplies exact membership authority for a member whose
    /// root association was already durably announced.
    binding_mode: enum { root, inherited } = .root,
};

pub const Position = struct { generation: Generation, sequence: ?journal.Seq };
pub const Cutoff = struct { generation: Generation, through: ?journal.Seq };
pub const Pass = struct {
    status: enum { drained, pending },
    position: ?Position,
};
const PageOutcome = enum { more, drained, changed };

pub const Projector = struct {
    allocator: Allocator,
    options: Options,
    position: ?Position = null,
    mutex: Io.Mutex = .init,

    pub fn init(allocator: Allocator, options: Options) Error!Projector {
        _ = try model.identifierLength(options.scope.control_run_id);
        _ = try model.identifierLength(options.scope.execution_id);
        if (options.limit == 0 or options.limit > page_size or options.source.max_entry_bytes == 0)
            return error.InvalidEvent;
        const run = try allocator.dupe(u8, options.scope.control_run_id);
        errdefer allocator.free(run);
        const execution = try allocator.dupe(u8, options.scope.execution_id);
        var owned = options;
        owned.scope = .{ .control_run_id = run, .execution_id = execution };
        return .{ .allocator = allocator, .options = owned };
    }

    pub fn deinit(projector: *Projector) void {
        projector.allocator.free(projector.options.scope.control_run_id);
        projector.allocator.free(projector.options.scope.execution_id);
        projector.* = undefined;
    }

    /// The host calls this outside the engine's write transaction. Each page
    /// attempt consumes budget, even when it races a concurrent rewind.
    pub fn catchUp(projector: *Projector, io: Io, budget: usize) Error!Pass {
        return projector.pump(io, budget, null);
    }

    /// Copy at most this committed snapshot's head. A moving generation or
    /// missing cutoff returns pending and leaves the last durable position.
    pub fn catchUpThrough(projector: *Projector, io: Io, budget: usize, cutoff: Cutoff) Error!Pass {
        try cutoff.generation.validate();
        if (cutoff.through) |seq| if (seq > journal.max_sequence) return error.InvalidEvent;
        return projector.pump(io, budget, cutoff);
    }

    fn pump(projector: *Projector, io: Io, budget: usize, cutoff: ?Cutoff) Error!Pass {
        if (budget == 0 or budget > max_pages_per_pass) return error.InvalidEvent;
        if (projector.options.binding_mode == .inherited and cutoff == null) return error.InvalidEvent;
        try projector.mutex.lock(io);
        defer projector.mutex.unlock(io);
        const options = projector.options;
        try projector.authorize(io);
        if (options.binding_mode == .root) {
            var binding_arena: std.heap.ArenaAllocator = .init(projector.allocator);
            defer binding_arena.deinit();
            try projector.publish(io, try wire.binding(binding_arena.allocator(), options.digest, options.scope));
        }

        for (0..budget) |_| {
            try io.checkCancel();
            try projector.authorize(io);
            switch (try projector.copyPage(io, cutoff)) {
                .drained => return .{ .status = .drained, .position = projector.position },
                .changed => break,
                .more => {},
            }
        }
        return .{ .status = .pending, .position = projector.position };
    }

    fn copyPage(projector: *Projector, io: Io, cutoff: ?Cutoff) Error!PageOutcome {
        const options = projector.options;
        const execution = options.scope.execution_id;
        const generation = try projector.readGeneration(io);
        if (cutoff) |cap| if (!generation.eql(cap.generation)) return .changed;
        const previous = projector.position;
        if (previous) |known| {
            if (generation.value < known.generation.value or
                (generation.value == known.generation.value and generation.after_seq != known.generation.after_seq))
                return error.DecodeFailed;
        }
        const same_generation = previous != null and generation.eql(previous.?.generation);
        const after: ?journal.Seq = if (same_generation) previous.?.sequence else null;
        if (cutoff) |cap| {
            if (same_generation and cap.through == after) return .drained;
            if (after) |seq| if (!within(cap, seq)) return .changed;
        }

        var detail: journal.ErrorDetail = .{};
        var page = options.source.entries(options.source.context, projector.allocator, io, .{
            .run_id = execution,
            .after = after,
            .limit = options.limit,
        }, &detail);
        defer if (page) |*value| value.deinit() else |_| {};
        if (page) |_| {} else |err| switch (err) {
            error.OutOfMemory, error.Canceled => return err,
            else => {},
        }
        const current = try projector.readGeneration(io);
        if (current.value < generation.value or
            (current.value == generation.value and current.after_seq != generation.after_seq)) return error.DecodeFailed;
        if (!generation.eql(current)) return if (cutoff == null) .more else .changed;

        try projector.authorize(io);
        if (generation.value != 0 and !same_generation)
            try projector.gap(io, generation.value, .{ .rewound = generation.after_seq });

        const checked = page catch |err| {
            if (err == error.Compacted) {
                const next = if (after) |seq| seq + 1 else 0;
                if (detail.checkpoint_seq) |checkpoint| if (checkpoint > next and checkpoint <= journal.max_sequence) {
                    if (cutoff) |cap| if (!within(cap, checkpoint)) return .changed;
                    try projector.gap(io, generation.value, .{ .compacted = checkpoint - 1 });
                    projector.position = .{ .generation = generation, .sequence = checkpoint - 1 };
                    return .more;
                };
            }
            if (journal.errorCode(err)) |code| try projector.gap(io, generation.value, .{ .page_read = .{
                .code = code,
                .after = signed(after),
            } });
            return err;
        };

        try validatePage(options, after, checked);
        var source_arena: std.heap.ArenaAllocator = .init(projector.allocator);
        defer source_arena.deinit();
        const source = try wire.copiedSource(source_arena.allocator(), options.digest, options.scope, generation);
        var visited = false;
        for (checked.entries) |entry| {
            if (cutoff) |cap| if (!within(cap, entry.seq)) break;
            try io.checkCancel();
            var item_arena: std.heap.ArenaAllocator = .init(projector.allocator);
            defer item_arena.deinit();
            const envelope = try wire.copied(item_arena.allocator(), options.scope, generation, source, entry);
            if (options.on_record) |hook| try hook.observe(hook.context, io, entry, generation);
            try projector.authorize(io);
            projector.publish(io, envelope) catch |err| switch (err) {
                error.InvalidEvent => try projector.gap(io, generation.value, .{ .invalid_event = entry.seq }),
                else => return err,
            };
            projector.position = .{ .generation = generation, .sequence = entry.seq };
            visited = true;
        }
        if (!visited and !same_generation) {
            projector.position = .{ .generation = generation, .sequence = null };
        }
        if (cutoff) |cap| {
            if (projector.position.?.sequence == cap.through) return .drained;
            return if (visited and checked.has_more) .more else .changed;
        }
        return if (checked.has_more) .more else .drained;
    }

    fn readGeneration(projector: *Projector, io: Io) Error!Generation {
        const options = projector.options;
        return options.source.generation(io, options.scope.execution_id) catch |err| {
            const last = projector.position;
            if (journal.errorCode(err)) |code| try projector.gap(io, null, .{ .generation_read = .{
                .code = code,
                .last = if (last) |position| position.generation.value else null,
                .after = if (last) |position| signed(position.sequence) else -1,
            } });
            return err;
        };
    }

    fn gap(projector: *Projector, io: Io, generation: ?u53, detail: wire.Gap) Error!void {
        var arena: std.heap.ArenaAllocator = .init(projector.allocator);
        defer arena.deinit();
        const options = projector.options;
        try projector.authorize(io);
        return projector.publish(io, try wire.gap(arena.allocator(), options.digest, options.scope, generation, detail));
    }

    fn authorize(projector: *Projector, io: Io) Error!void {
        const options = projector.options;
        var arena: std.heap.ArenaAllocator = .init(projector.allocator);
        defer arena.deinit();
        if (!try options.authority.verify(options.authority.context, arena.allocator(), io, options.scope))
            return error.FenceLost;
    }

    fn publish(projector: *Projector, io: Io, input: journal.Input) Error!void {
        const destination = projector.options.destination;
        const receipt = try destination.append(destination.context, projector.allocator, io, input);
        const expected = input.source_seq orelse return error.ProjectionFailed;
        switch (receipt) {
            .accepted => |written| if (written.source_seq != expected or written.seq > journal.max_sequence)
                return error.ProjectionFailed,
            .duplicate => |existing| if (existing.source_seq != expected or existing.seq > journal.max_sequence or existing.status != .committed)
                return error.ProjectionFailed,
        }
    }
};

/// The engine source must be committed raw native evidence. Seeing a bridge
/// record on the input partition is a refusal, including accidental self-copy.
fn validatePage(options: Options, after: ?journal.Seq, page: journal.EntriesPage) Error!void {
    if (page.entries.len > options.limit or (page.has_more and page.entries.len == 0)) return error.DecodeFailed;
    var prior = after;
    for (page.entries) |entry| {
        if (!std.mem.eql(u8, entry.run_id, options.scope.execution_id) or
            (prior != null and entry.seq <= prior.?) or entry.seq > journal.max_sequence or
            entry.source_seq > journal.max_sequence or entry.emitted_at_ms > model.max_timestamp or
            entry.payload_json.len +| entry.meta_json.len > options.source.max_entry_bytes or
            std.mem.eql(u8, entry.event_type, bound_event) or std.mem.eql(u8, entry.event_type, copied_event) or
            std.mem.eql(u8, entry.event_type, gap_event)) return error.DecodeFailed;
        _ = model.identifierLength(entry.source_id) catch return error.DecodeFailed;
        _ = model.identifierLength(entry.event_type) catch return error.DecodeFailed;
        if (entry.event_id.len == 0 or entry.event_id.len > model.max_identifier_length * 6 + 64 or
            !std.unicode.utf8ValidateSlice(entry.event_id) or std.mem.indexOfScalar(u8, entry.event_id, 0) != null)
            return error.DecodeFailed;
        prior = entry.seq;
    }
}

fn signed(sequence: ?journal.Seq) i64 {
    return if (sequence) |value| @intCast(value) else -1;
}

fn within(cutoff: Cutoff, seq: journal.Seq) bool {
    return seq <= (cutoff.through orelse return false);
}

/// Injection adapter for an already scoped Control journal.
pub const JournalDestination = struct {
    control: journal.Journal,

    pub fn service(destination: *const JournalDestination) Destination {
        return .{ .context = destination, .append = append };
    }

    fn append(context: ?*const anyopaque, allocator: Allocator, io: Io, input: journal.Input) Error!journal.DurableReceipt {
        const destination: *const JournalDestination = @ptrCast(@alignCast(context orelse return error.SinkFailed));
        var control = destination.control;
        control.io = io;
        return control.emitDurableUnfenced(allocator, input);
    }
};
