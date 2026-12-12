//! Read-only debt reconciliation over committed selection and settlement records.
const std = @import("std");
const journal = @import("../journal/model.zig");
const store = @import("../journal_upstream_store.zig");
const plan = @import("../plan.zig");
const scheduler_api = @import("plan_scheduler.zig");
const beliefs = @import("plan_selection_wire.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;
const deferred = "flows.engine.selection-deferred";
const settled = "flows.engine.node-settled";

pub const Error = journal.JournalError;
pub const RecertificationError = Error || scheduler_api.Error || error{InvalidRecertification};
pub const page_size = 512;

pub const Entry = struct {
    plan_id: []const u8,
    node_id: []const u8,
    /// Historical records admit any nonempty key string. Repayment compares
    /// the stored key verbatim.
    plan_key: []const u8,
    edge: beliefs.Edge,
    likelihood: f64,
    seq: journal.Seq,

    fn clone(entry: Entry, arena: Allocator) Allocator.Error!Entry {
        return .{
            .plan_id = try arena.dupe(u8, entry.plan_id),
            .node_id = try arena.dupe(u8, entry.node_id),
            .plan_key = try arena.dupe(u8, entry.plan_key),
            .edge = try entry.edge.clone(arena),
            .likelihood = entry.likelihood,
            .seq = entry.seq,
        };
    }
};

pub const Owned = struct {
    arena: std.heap.ArenaAllocator,
    entries: []const Entry,

    pub fn deinit(result: *Owned) void {
        result.arena.deinit();
        result.* = undefined;
    }
};

pub const Reader = struct {
    context: ?*const anyopaque,
    entries: *const fn (?*const anyopaque, Allocator, Io, journal.EntriesOptions) Error!journal.EntriesPage,

    pub fn committed(journal_store: *const store.Store) Reader {
        return .{ .context = journal_store, .entries = read };
    }

    fn read(context: ?*const anyopaque, allocator: Allocator, io: Io, options: journal.EntriesOptions) Error!journal.EntriesPage {
        const journal_store: *const store.Store = @ptrCast(@alignCast(context orelse return error.ReadFailed));
        try io.checkCancel();
        return journal_store.entries(allocator, options, null);
    }
};

pub const Options = struct { repaid_by: []const []const u8 = &.{} };

/// Fold the original run first and then each explicitly authorized repayer.
/// Repaying runs provide only settlements, even if they record their own debt.
pub fn debt(allocator: Allocator, io: Io, reader: Reader, run_id: []const u8, options: Options) Error!Owned {
    var open: Open = .{ .allocator = allocator };
    defer open.deinit();
    try open.readRun(io, reader, run_id, .opening);
    for (options.repaid_by) |repayer| try open.readRun(io, reader, repayer, .repaying);

    var arena: std.heap.ArenaAllocator = .init(allocator);
    errdefer arena.deinit();
    const scratch = arena.allocator();
    const ordered = try allocator.alloc(Pending, open.nodes.count());
    defer allocator.free(ordered);
    var cursor = open.nodes.valueIterator();
    var index: usize = 0;
    while (cursor.next()) |pending| : (index += 1) ordered[index] = pending.*;
    std.mem.sortUnstable(Pending, ordered, {}, Pending.before);
    const entries = try scratch.alloc(Entry, ordered.len);
    for (ordered, entries) |pending, *entry| {
        try io.checkCancel();
        entry.* = try pending.entry.clone(scratch);
    }
    return .{ .arena = arena, .entries = entries };
}

const Pending = struct {
    arena: std.heap.ArenaAllocator,
    entry: Entry,
    /// Replacing a still-open key keeps its first insertion position, as in
    /// the upstream Map. Closing and reopening moves it to the later position.
    opened_at: journal.Seq,

    fn before(_: void, left: Pending, right: Pending) bool {
        return left.opened_at < right.opened_at;
    }
};

const Open = struct {
    allocator: Allocator,
    nodes: std.StringHashMapUnmanaged(Pending) = .empty,

    fn deinit(open: *Open) void {
        var cursor = open.nodes.valueIterator();
        while (cursor.next()) |pending| pending.arena.deinit();
        open.nodes.deinit(open.allocator);
    }

    fn readRun(open: *Open, io: Io, reader: Reader, run_id: []const u8, mode: enum { opening, repaying }) Error!void {
        var options: journal.EntriesOptions = .{ .run_id = run_id, .limit = page_size };
        try options.validate();
        while (true) {
            try io.checkCancel();
            var page = try reader.entries(reader.context, open.allocator, io, options);
            defer page.deinit();
            if (page.entries.len > options.limit or (page.has_more and page.entries.len == 0)) return error.ReadFailed;
            for (page.entries) |row| {
                try io.checkCancel();
                if (!std.mem.eql(u8, options.run_id, row.run_id) or row.seq > journal.max_sequence or
                    (options.after != null and row.seq <= options.after.?))
                    return error.DecodeFailed;
                options.after = row.seq;
                if (mode == .opening and std.mem.eql(u8, row.event_type, deferred)) {
                    var scratch: std.heap.ArenaAllocator = .init(open.allocator);
                    defer scratch.deinit();
                    const entry = try decodeDeferral(scratch.allocator(), row) orelse continue;
                    try open.put(entry);
                } else if (std.mem.eql(u8, row.event_type, settled)) {
                    var scratch: std.heap.ArenaAllocator = .init(open.allocator);
                    defer scratch.deinit();
                    const key = try closedKey(scratch.allocator(), row.payload_json) orelse continue;
                    if (open.nodes.fetchRemove(key)) |existing| {
                        var removed = existing.value;
                        removed.arena.deinit();
                    }
                }
            }
            if (!page.has_more) return;
        }
    }

    fn put(open: *Open, entry: Entry) Allocator.Error!void {
        var captured: std.heap.ArenaAllocator = .init(open.allocator);
        errdefer captured.deinit();
        const copy = try entry.clone(captured.allocator());
        const found = try open.nodes.getOrPut(open.allocator, copy.plan_key);
        var first = copy.seq;
        if (found.found_existing) {
            var previous = found.value_ptr.*;
            first = previous.opened_at;
            found.key_ptr.* = copy.plan_key;
            previous.arena.deinit();
        }
        found.value_ptr.* = .{ .arena = captured, .entry = copy, .opened_at = first };
    }
};

fn decodeDeferral(arena: Allocator, row: journal.Entry) Error!?Entry {
    const value = try object(arena, row.payload_json) orelse return null;
    const plan_id = validName(value.get("planId")) orelse return null;
    const node_id = validName(value.get("nodeId")) orelse return null;
    const plan_key = validName(value.get("planKey")) orelse return null;
    const raw_edge = value.get("edge") orelse return null;
    // A historical likelihood is any real numeric JSON value. It may fall
    // outside the domain of today's live verdicts.
    const raw_likelihood = value.get("likelihood") orelse return null;
    const likelihood: f64 = switch (raw_likelihood) {
        .float => |number| number,
        .integer => |number| @floatFromInt(number),
        .number_string => |number| std.fmt.parseFloat(f64, number) catch return null,
        else => return null,
    };
    const edge_bytes = beliefs.encode(arena, raw_edge) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidSelection => return null,
    };
    const edge = beliefs.decode(beliefs.Edge, arena, edge_bytes) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidSelection => return null,
    };
    return .{ .plan_id = plan_id, .node_id = node_id, .plan_key = plan_key, .edge = edge, .likelihood = likelihood, .seq = row.seq };
}

fn closedKey(arena: Allocator, bytes: []const u8) Error!?[]const u8 {
    const value = try object(arena, bytes) orelse return null;
    const outcome = validName(value.get("outcome")) orelse return null;
    if (!std.mem.eql(u8, outcome, "built") and !std.mem.eql(u8, outcome, "clean") and !std.mem.eql(u8, outcome, "failed"))
        return null;
    return validName(value.get("planKey"));
}

fn object(arena: Allocator, bytes: []const u8) Error!?std.json.ObjectMap {
    const decoded = std.json.parseFromSliceLeaky(Json, arena, bytes, .{
        .allocate = .alloc_always,
        .duplicate_field_behavior = .use_last,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return null,
    };
    return if (decoded == .object) decoded.object else null;
}

fn validName(value: ?Json) ?[]const u8 {
    const field = value orelse return null;
    if (field != .string or !beliefs.validName(field.string)) return null;
    return field.string;
}

pub const Runner = struct {
    context: ?*const anyopaque,
    run: *const fn (?*const anyopaque, Allocator, Io, plan.Plan, scheduler_api.Options) scheduler_api.Error!scheduler_api.Report,

    pub fn scheduler(services: *const scheduler_api.Services) Runner {
        return .{ .context = services, .run = runPlan };
    }

    fn runPlan(context: ?*const anyopaque, allocator: Allocator, io: Io, compiled: plan.Plan, options: scheduler_api.Options) scheduler_api.Error!scheduler_api.Report {
        const services: *const scheduler_api.Services = @ptrCast(@alignCast(context orelse return error.DispatchFailed));
        return scheduler_api.run(allocator, io, compiled, options, services.*);
    }
};

pub const Recertification = struct {
    compiled: plan.Plan,
    deferring_run_id: []const u8,
    options: scheduler_api.Options,
};

pub const Recertified = struct {
    allocator: Allocator,
    run_id: []u8,
    report: scheduler_api.Report,
    remaining: Owned,

    pub fn deinit(result: *Recertified) void {
        result.remaining.deinit();
        result.report.deinit();
        result.allocator.free(result.run_id);
        result.* = undefined;
    }
};

/// Run the exact supplied plan with full selection under a distinct run ID.
/// Only the read-side debt query ever touches the deferring run.
pub fn recertify(allocator: Allocator, io: Io, reader: Reader, runner: Runner, input: Recertification) RecertificationError!Recertified {
    try io.checkCancel();
    _ = try journal.identifierLength(input.deferring_run_id);
    _ = try journal.identifierLength(input.options.run_id);
    if (std.mem.eql(u8, input.deferring_run_id, input.options.run_id)) return error.InvalidRecertification;
    const id = try allocator.dupe(u8, input.options.run_id);
    errdefer allocator.free(id);
    var full = input.options;
    full.selection.full = true;
    var report = try runner.run(runner.context, allocator, io, input.compiled, full);
    errdefer report.deinit();
    const remaining = try debt(allocator, io, reader, input.deferring_run_id, .{ .repaid_by = &.{id} });
    return .{ .allocator = allocator, .run_id = id, .report = report, .remaining = remaining };
}
