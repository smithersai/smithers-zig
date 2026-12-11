//! Read-only Smithers debugger projections over native run and journal stores.
const std = @import("std");
const run_store = @import("run_store.zig");
const journal = @import("journal.zig");
const present = @import("debugger/presentation.zig");
const timeline = @import("debugger/steps.zig");

pub const model = @import("debugger/model.zig");
pub const CommandError = model.CommandError;
pub const Catalog = model.Catalog;
pub const RunList = model.RunList;
pub const RunView = model.RunView;
pub const Result = model.Result;

const Allocator = std.mem.Allocator;
const Arena = std.heap.ArenaAllocator;
const ReadError = model.ReadError;
const page_size = 32;

pub const Debugger = struct {
    store: run_store.RunStore,
    journal: journal.Journal,
    catalog: Catalog,

    /// Returned strings and rows belong to the caller's arena.
    pub fn list(service: Debugger, arena: *Arena, io: std.Io, request: model.ListRequest) model.HostError!Result(RunList) {
        return .{ .ok = service.listRuns(arena, io, request) catch |err| return failed(RunList, err, null) };
    }

    /// Returns a selected run and its root-to-selected debugger stack.
    pub fn show(service: Debugger, arena: *Arena, io: std.Io, request: model.ShowRequest) model.HostError!Result(RunView) {
        var detail: journal.ErrorDetail = .{};
        return .{ .ok = service.showRun(arena, io, request, &detail) catch |err| return failed(RunView, err, detail.checkpoint_seq) };
    }

    fn listRuns(service: Debugger, result: *Arena, io: std.Io, request: model.ListRequest) ReadError!RunList {
        var scratch: Arena = .init(result.child_allocator);
        defer scratch.deinit();
        const allocator = result.allocator();
        if (request.script) |script| if (!model.validId(script)) return error.InvalidInput;
        const limit = listLimit(request.limit);
        if (limit == 0) return .{ .runs = &.{} };
        try io.checkCancel();
        const roots = try service.catalog.roots(service.catalog.context, scratch.allocator(), io, request.script, limit);
        if (roots.len > limit) return error.PersistenceFailed;
        var rows: std.ArrayList(model.RunSummary) = .empty;
        var ids: std.StringHashMapUnmanaged(void) = .empty;
        var last: ?i64 = null;
        for (roots) |root| {
            try io.checkCancel();
            if (!validRoot(root)) return error.PersistenceFailed;
            if (request.script) |script| if (!same(script, root.scriptId)) return error.PersistenceFailed;
            if (last) |time| if (time < root.startedAtMs) return error.PersistenceFailed;
            last = root.startedAtMs;
            if ((try ids.getOrPut(scratch.allocator(), root.runId)).found_existing) return error.PersistenceFailed;
            var loaded = (try service.getRun(io, root.runId)) orelse continue;
            defer loaded.deinit();
            const row = loaded.row();
            try rows.append(allocator, .{
                .runId = try allocator.dupe(u8, row.runId),
                .scriptId = try allocator.dupe(u8, root.scriptId),
                .revision = root.revision,
                .skill = try duplicate(allocator, root.skill),
                .status = row.snapshot.status,
                .createdAtMs = row.createdAtMs,
                .finishedAtMs = row.finishedAtMs,
            });
        }
        return .{ .runs = try rows.toOwnedSlice(allocator) };
    }

    fn showRun(service: Debugger, result: *Arena, io: std.Io, request: model.ShowRequest, detail: *journal.ErrorDetail) ReadError!RunView {
        if (!model.validId(request.run) or request.limit == 0 or request.limit > model.maximum_events) return error.InvalidInput;
        if (request.afterSeq) |seq| if (seq > journal.max_sequence) return error.InvalidInput;
        const allocator = result.allocator();
        var temporary: Arena = .init(result.child_allocator);
        defer temporary.deinit();
        const scratch = temporary.allocator();
        var selected = (try service.getRun(io, request.run)) orelse return error.RunNotFound;
        defer selected.deinit();
        const state = (try present.parse(result.child_allocator, selected.row().stateJson)) orelse return error.InvalidRunState;
        defer state.deinit();

        const reverse = try service.chain(scratch, result.child_allocator, io, selected.row().*, state.value);
        const top = reverse[reverse.len - 1];
        const root = (try service.catalog.root(service.catalog.context, scratch, io, top.runId)) orelse return error.RunNotFound;
        if (!validRoot(root) or !same(top.runId, root.runId)) return error.PersistenceFailed;
        const source = (try service.catalog.source(service.catalog.context, scratch, io, root.scriptId, root.revision)) orelse model.Source{ .text = "" };
        if (!validSource(source)) return error.PersistenceFailed;
        const frames = try allocator.alloc(model.Frame, reverse.len);
        for (frames, 0..) |*frame, index| {
            const entry = reverse[reverse.len - 1 - index];
            const declared = declaration(source, entry.flow);
            const call_line = if (index == 0) null else entry.callLine orelse uniqueCall(source, frames[index - 1].flow, entry.flow);
            frame.* = .{
                .runId = try allocator.dupe(u8, entry.runId),
                .flow = try allocator.dupe(u8, entry.flow),
                .status = entry.status,
                .line = if (declared) |item| item.line else null,
                .callLine = call_line,
            };
        }
        const current = frames[frames.len - 1];
        const declaration_here = declaration(source, current.flow);
        var log = service.journal;
        log.io = io;
        const head = log.head(current.runId) catch |err| return journalFailure(err);
        var first = if (head.after_seq) |after| after + 1 else null;
        const seen = try events(log, allocator, result.child_allocator, request, head.max_seq, &first, detail);
        const folded = try steps(log, allocator, result.child_allocator, request.run, head.max_seq, &first, current, source, detail);
        var preview_arena: Arena = .init(result.child_allocator);
        defer preview_arena.deinit();
        const preview_buffer = preview_arena.allocator();
        const payload = present.field(state.value, "payload");
        const raw_result = present.field(state.value, "result");
        const row = selected.row();
        return .{
            .runId = current.runId,
            .rootRunId = frames[0].runId,
            .scriptId = try allocator.dupe(u8, root.scriptId),
            .revision = root.revision,
            .skill = try duplicate(allocator, root.skill),
            .flow = current.flow,
            .status = current.status,
            .createdAtMs = row.createdAtMs,
            .startedAtMs = row.startedAtMs,
            .finishedAtMs = row.finishedAtMs,
            .input = try present.preview(allocator, preview_buffer, log.redactor, payload),
            .result = if (raw_result == .null and current.status != .completed) null else try present.preview(allocator, preview_buffer, log.redactor, raw_result),
            .failure = try present.failure(allocator, preview_buffer, log.redactor, present.field(state.value, "failure"), present.quantity(state.value, "attempt")),
            .stack = frames,
            .steps = folded.steps,
            .source = .{
                .text = try allocator.dupe(u8, source.text),
                .line = if (declaration_here) |item| item.line else null,
                .endLine = if (declaration_here) |item| item.endLine else null,
            },
            .events = seen.events,
            .journal = .{ .afterSeq = seen.after, .nextSeq = seen.next, .hasMore = seen.more, .historyStartSeq = first },
            .traceIncomplete = folded.more or first != null,
        };
    }

    fn chain(service: Debugger, arena: Allocator, heap: Allocator, io: std.Io, selected: run_store.RunRow, state: present.Json) ReadError![]const model.Frame {
        var frames: std.ArrayList(model.Frame) = .empty;
        const flow = try stateFlow(state);
        try frames.append(arena, .{
            .runId = try arena.dupe(u8, selected.runId),
            .flow = try arena.dupe(u8, flow),
            .status = selected.snapshot.status,
            .line = null,
            .callLine = null,
        });
        while (true) {
            try io.checkCancel();
            const current = &frames.items[frames.items.len - 1];
            const link = (try service.catalog.parent(service.catalog.context, arena, io, current.runId)) orelse return frames.items;
            if (frames.items.len == model.maximum_stack) return error.LineageLimit;
            if (!model.validId(link.parentRunId) or link.callLine == 0) return error.PersistenceFailed;
            for (frames.items) |frame| if (same(frame.runId, link.parentRunId)) return error.LineageLimit;
            current.callLine = link.callLine;
            var parent = (try service.getRun(io, link.parentRunId)) orelse return error.RunNotFound;
            defer parent.deinit();
            const row = parent.row();
            const decoded = (try present.parse(heap, row.stateJson)) orelse return error.InvalidRunState;
            defer decoded.deinit();
            try frames.append(arena, .{
                .runId = try arena.dupe(u8, row.runId),
                .flow = try arena.dupe(u8, try stateFlow(decoded.value)),
                .status = row.snapshot.status,
                .line = null,
                .callLine = null,
            });
        }
    }

    fn getRun(service: Debugger, io: std.Io, id: []const u8) ReadError!?run_store.Read {
        var store = service.store;
        store.io = io;
        return store.get(id) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |host| host,
            error.NotFoundRow => null,
            error.DecodeFailed, error.InvalidRun => error.InvalidRunState,
            else => error.PersistenceFailed,
        };
    }
};

const EventRead = struct { events: []const model.Event, after: ?journal.Seq, next: ?journal.Seq, more: bool };
fn events(log: journal.Journal, output: Allocator, heap: Allocator, request: model.ShowRequest, tail: ?journal.Seq, floor: *?journal.Seq, detail: *journal.ErrorDetail) ReadError!EventRead {
    var shown: std.ArrayList(model.Event) = .empty;
    var start = request.afterSeq;
    var cursor = start;
    var more = false;
    var recovered = false;
    var bytes: usize = 0;
    const latest = tail orelse return .{ .events = &.{}, .after = start, .next = cursor, .more = false };
    read: while (shown.items.len < request.limit) {
        try log.io.checkCancel();
        if (cursor) |after| if (after >= latest) break;
        const count = @min(page_size, request.limit - shown.items.len);
        var page = log.entriesWithDetail(heap, .{ .run_id = request.run, .after = cursor, .limit = count }, detail) catch |err| {
            if (err == error.Compacted and request.afterSeq == null and shown.items.len == 0 and !recovered) {
                const checkpoint = detail.checkpoint_seq orelse return error.Compacted;
                if (checkpoint == 0 or checkpoint > latest) return error.PersistenceFailed;
                const resumed = checkpoint - 1;
                if (cursor != null and cursor.? >= resumed) return error.PersistenceFailed;
                floor.* = checkpoint;
                start = resumed;
                cursor = resumed;
                recovered = true;
                continue;
            }
            return journalFailure(err);
        };
        defer page.deinit();
        try checkPage(page, request.run, cursor, count);
        more = page.has_more;
        for (page.entries) |entry| {
            if (entry.seq > latest) {
                more = false;
                break;
            }
            if (shown.items.len > 0 and entry.payload_json.len > model.maximum_scan_bytes - bytes) {
                more = true;
                break :read;
            }
            bytes += @min(entry.payload_json.len, model.maximum_scan_bytes - bytes);
            var scratch: Arena = .init(heap);
            defer scratch.deinit();
            try shown.append(output, try present.event(output, scratch.allocator(), log.redactor, entry));
            cursor = entry.seq;
        }
        if (!more) break;
    }
    return .{ .events = try shown.toOwnedSlice(output), .after = start, .next = cursor, .more = more and (cursor == null or cursor.? < latest) };
}

const StepsRead = struct { steps: []const model.Step, more: bool };
fn steps(log: journal.Journal, output: Allocator, heap: Allocator, id: []const u8, tail: ?journal.Seq, floor: *?journal.Seq, frame: model.Frame, source: model.Source, detail: *journal.ErrorDetail) ReadError!StepsRead {
    const latest = tail orelse return .{ .steps = &.{}, .more = false };
    var staging: Arena = .init(heap);
    defer staging.deinit();
    var fold: timeline.Fold = .{};
    var count: usize = 0;
    var more = false;
    var recovered = false;
    var bytes: usize = 0;
    var cursor = if (floor.*) |first| first - 1 else null;
    read: while (count < model.maximum_trace_events) {
        try log.io.checkCancel();
        if (cursor) |after| if (after >= latest) break;
        const limit = @min(page_size, model.maximum_trace_events - count);
        var page = log.entriesWithDetail(heap, .{ .run_id = id, .after = cursor, .event_types = timeline.event_types, .limit = limit }, detail) catch |err| {
            if (err == error.Compacted and count == 0 and !recovered) {
                const checkpoint = detail.checkpoint_seq orelse return error.Compacted;
                if (checkpoint == 0 or checkpoint > latest) return error.PersistenceFailed;
                if (cursor != null and cursor.? >= checkpoint - 1) return error.PersistenceFailed;
                floor.* = checkpoint;
                cursor = checkpoint - 1;
                recovered = true;
                continue;
            }
            return journalFailure(err);
        };
        defer page.deinit();
        try checkPage(page, id, cursor, limit);
        more = page.has_more;
        for (page.entries) |entry| {
            if (entry.seq > latest) {
                more = false;
                break;
            }
            if (entry.payload_json.len > model.maximum_scan_bytes - bytes) {
                more = true;
                break :read;
            }
            bytes += entry.payload_json.len;
            var scratch: Arena = .init(heap);
            defer scratch.deinit();
            try fold.add(staging.allocator(), scratch.allocator(), log.redactor, entry);
            cursor = entry.seq;
            count += 1;
        }
        if (!more) break;
    }
    return .{ .steps = try fold.project(output, staging.allocator(), frame.status, frame.flow, source), .more = more and (cursor == null or cursor.? < latest) };
}

fn checkPage(page: journal.EntriesPage, run: []const u8, cursor: ?journal.Seq, limit: usize) ReadError!void {
    if (page.entries.len > limit or (page.entries.len == 0 and page.has_more)) return error.PersistenceFailed;
    var previous = cursor;
    for (page.entries) |entry| {
        if (!same(entry.run_id, run) or !model.validId(entry.event_type) or entry.seq > journal.max_sequence) return error.PersistenceFailed;
        if (previous) |seq| if (entry.seq <= seq) return error.PersistenceFailed;
        previous = entry.seq;
    }
}

fn stateFlow(state: present.Json) ReadError![]const u8 {
    const flow = present.text(state, "flowName") orelse return error.InvalidRunState;
    if (!model.validId(flow)) return error.InvalidRunState;
    return flow;
}

fn listLimit(raw: ?f64) usize {
    const count = raw orelse 50;
    if (!std.math.isFinite(count)) return 50;
    return @intFromFloat(@max(0, @min(model.maximum_list_runs, @trunc(count))));
}

fn declaration(source: model.Source, flow: []const u8) ?model.Declaration {
    for (source.declarations) |entry| if (same(entry.flow, flow)) return entry;
    return null;
}

fn uniqueCall(source: model.Source, flow: []const u8, action: []const u8) ?u32 {
    var line: ?u32 = null;
    for (source.calls) |call| {
        if (!same(call.flow, flow) or !same(call.tag, action)) continue;
        if (line != null) return null;
        line = call.line;
    }
    return line;
}

fn validSource(source: model.Source) bool {
    if (source.text.len > model.maximum_source_bytes or !std.unicode.utf8ValidateSlice(source.text)) return false;
    if (source.declarations.len > model.maximum_trace_events or source.calls.len > model.maximum_trace_events or source.handlers.len > model.maximum_trace_events) return false;
    for (source.declarations) |entry| if (!model.validId(entry.flow) or entry.line == 0 or entry.endLine < entry.line) return false;
    for (source.calls) |site| if (!model.validId(site.flow) or !model.validId(site.tag) or site.line == 0) return false;
    for (source.handlers) |entry| if (!model.validId(entry.tag) or entry.line == 0) return false;
    return true;
}

fn validRoot(root: model.Root) bool {
    if (!model.validId(root.runId) or !model.validId(root.scriptId) or root.revision == 0 or root.startedAtMs < 0) return false;
    return if (root.skill) |skill| model.validId(skill) else true;
}

fn duplicate(allocator: Allocator, text: ?[]const u8) Allocator.Error!?[]const u8 {
    return if (text) |value| try allocator.dupe(u8, value) else null;
}

fn same(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}

fn journalFailure(err: journal.JournalError) ReadError {
    return switch (err) {
        error.OutOfMemory, error.Canceled, error.Compacted => |known| known,
        else => error.PersistenceFailed,
    };
}

fn failed(comptime T: type, err: ReadError, checkpoint: ?journal.Seq) model.HostError!Result(T) {
    return .{ .fail = switch (err) {
        error.OutOfMemory, error.Canceled => |host| return host,
        error.RunNotFound => .{ .code = .run_not_found },
        error.InvalidInput => .{ .code = .invalid_input },
        error.InvalidRunState => .{ .code = .invalid_run_state },
        error.PersistenceFailed => .{ .code = .persistence_failed },
        error.LineageLimit => .{ .code = .lineage_limit },
        error.Compacted => .{ .code = .events_compacted, .checkpointSeq = checkpoint },
    } };
}

test {
    _ = @import("debugger/conformance.zig");
}
