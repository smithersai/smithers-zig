//! The journal paging loop and run history reads that fork and rewind share.
const std = @import("std");
const journal = @import("../journal.zig");
const travel = @import("../time_travel.zig");
const wire = @import("wire.zig");

const Allocator = std.mem.Allocator;
const Error = travel.TimeTravelError;
const Operation = travel.Operation;

/// A journal that also reports how often a run's history was rewritten.
/// Without a generation, commit evidence falls back to the live suffix.
pub const History = struct {
    reader: travel.JournalReader,
    generation: ?Generation = null,

    pub const Generation = struct {
        context: *const anyopaque,
        read_fn: *const fn (*const anyopaque, std.Io, journal.RunId) journal.JournalError!u64,
    };

    pub fn fromJournal(log: *const journal.Journal) History {
        return .{ .reader = .fromJournal(log), .generation = .{ .context = log, .read_fn = headGeneration } };
    }

    fn headGeneration(context: *const anyopaque, io: std.Io, run_id: journal.RunId) journal.JournalError!u64 {
        var log = @as(*const journal.Journal, @ptrCast(@alignCast(context))).*;
        log.io = io;
        return (try log.head(run_id)).generation;
    }

    pub fn generationOf(history: History, op: *Operation, run_id: journal.RunId) Error!?u64 {
        const port = history.generation orelse return null;
        return port.read_fn(port.context, op.io, run_id) catch |err|
            op.wrap(err, error.Unknown, "could not read journal generation for {s}", .{run_id});
    }

    /// Reads one page and reports any refusal as `failure`.
    pub fn page(history: History, op: *Operation, options: journal.EntriesOptions, failure: []const u8) Error!journal.EntriesPage {
        var detail: journal.ErrorDetail = .{};
        return history.read(op, options, &detail) catch |err| op.wrap(err, error.Unknown, "{s}", .{failure});
    }

    fn read(history: History, op: *Operation, options: journal.EntriesOptions, detail: *journal.ErrorDetail) journal.JournalError!journal.EntriesPage {
        return history.reader.entries_fn(history.reader.context, op.io, op.arena, options, detail);
    }

    /// Reports whether the run holds any record above `seq`.
    pub fn extendsPast(history: History, op: *Operation, run_id: journal.RunId, seq: journal.Seq, failure: []const u8) Error!bool {
        var found = try history.page(op, .{ .run_id = run_id, .after = seq, .limit = 1 }, failure);
        defer found.deinit();
        return found.entries.len != 0;
    }

    /// Sequence zero is always addressable. Any other frame needs its exact
    /// record, on its own lineage or carrying none.
    pub fn addresses(history: History, op: *Operation, position: travel.Position) Error!bool {
        const frame = position.frame;
        if (frame.seq == 0) return true;
        const failure = try op.text("could not read journal for {s}", .{position.run_id});
        var found = try history.page(op, .{ .run_id = position.run_id, .after = frame.seq - 1, .limit = 1 }, failure);
        defer found.deinit();
        if (found.entries.len == 0 or found.entries[0].seq != frame.seq) return false;
        const lineage = try lineageOf(op.arena, found.entries[0]) orelse return true;
        return std.mem.eql(u8, lineage, frame.lineage_id);
    }
};

fn compacted(op: *Operation, run_id: []const u8, seq: journal.Seq) Error {
    const err = op.refuse(
        error.NotFound,
        "run {s} is compacted through sequence {d}; history below that checkpoint no longer exists",
        .{ run_id, seq },
    );
    op.refusal.checkpoint_seq = seq;
    return err;
}

/// The lineage an entry names, or null when its open metadata names none.
pub fn lineageOf(arena: Allocator, entry: journal.Entry) Allocator.Error!?[]const u8 {
    const meta = wire.parse(arena, entry.meta_json) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Malformed => return null,
    };
    const fields = wire.Reader.init(meta) catch return null;
    return fields.identifier("lineageId") catch null;
}

pub const Flow = enum { more, stop };

pub const PageOptions = struct {
    run_id: journal.RunId,
    after: ?journal.Seq = null,
    page_size: usize,
    /// A reader may ignore the filter, so a visitor still checks each type.
    event_types: ?[]const []const u8 = null,
    label: []const u8,
    failure: []const u8,
};

/// Visits a run's history page by page until it ends or `visit` stops. The
/// visitor borrows each page. A page that claims more but does not advance is
/// refused, because hiding part of a suffix would hide the effects in it. A
/// read below the compaction floor is refused with that floor.
pub fn forEachPage(
    op: *Operation,
    history: History,
    options: PageOptions,
    context: anytype,
    comptime visit: fn (@TypeOf(context), *Operation, []const journal.Entry) Error!Flow,
) Error!void {
    var after = options.after;
    while (true) {
        var detail: journal.ErrorDetail = .{};
        var page = history.read(op, .{
            .run_id = options.run_id,
            .after = after,
            .event_types = options.event_types,
            .limit = options.page_size,
        }, &detail) catch |err| {
            if (err == error.Compacted) if (detail.checkpoint_seq) |seq| return compacted(op, options.run_id, seq);
            return op.wrap(err, error.Unknown, "{s}", .{options.failure});
        };
        defer page.deinit();
        var next = after;
        for (page.entries) |entry| {
            if (entry.seq > journal.max_sequence) return op.refuse(error.Invalid, "{s} returned an invalid sequence for {s}", .{ options.label, options.run_id });
            next = if (next) |seq| @max(seq, entry.seq) else entry.seq;
        }
        if (try visit(context, op, page.entries) == .stop or !page.has_more) return;
        if (page.entries.len == 0) return op.refuse(error.Invalid, "{s} returned an empty continuation page for {s}", .{ options.label, options.run_id });
        if (after) |seq| if (next.? <= seq) return op.refuse(error.Invalid, "{s} pagination did not advance for {s}", .{ options.label, options.run_id });
        after = next;
    }
}

/// Effect boundary records above a frame, with the size of the whole suffix.
pub const Suffix = struct {
    boundary: []const journal.Entry,
    count: usize,
    tail_seq: ?journal.Seq,
};

pub const SuffixOptions = struct {
    position: travel.Position,
    page_size: usize,
    max_entries: usize,
    failure: []const u8,
};

pub fn readSuffix(op: *Operation, history: History, comptime verb: []const u8, options: SuffixOptions) Error!Suffix {
    const Scan = struct {
        options: SuffixOptions,
        boundary: std.ArrayList(journal.Entry) = .empty,
        count: usize = 0,
        tail_seq: ?journal.Seq = null,

        fn visit(scan: *@This(), operation: *Operation, entries: []const journal.Entry) Error!Flow {
            for (entries) |entry| {
                scan.count += 1;
                if (scan.count > scan.options.max_entries) return operation.exceeded(verb, scan.options.position.run_id, scan.options.max_entries);
                scan.tail_seq = @max(scan.tail_seq orelse entry.seq, entry.seq);
                if (!std.mem.eql(u8, entry.event_type, travel.effect_boundary.event_type)) continue;
                try scan.boundary.append(operation.arena, try entry.clone(operation.arena));
            }
            return .more;
        }
    };
    var scan: Scan = .{ .options = options };
    try forEachPage(op, history, .{
        .run_id = options.position.run_id,
        .after = options.position.frame.seq,
        .page_size = options.page_size,
        .label = if (comptime std.mem.eql(u8, verb, "fork")) "journal fork" else "journal suffix",
        .failure = options.failure,
    }, &scan, Scan.visit);
    return .{ .boundary = scan.boundary.items, .count = scan.count, .tail_seq = scan.tail_seq };
}
