//! Pinned debugger run views and host-owned revision metadata.
const std = @import("std");
const run_store = @import("../run_store.zig");
const journal = @import("../journal.zig");

pub const HostError = std.mem.Allocator.Error || std.Io.Cancelable;
pub const BackendError = HostError || error{PersistenceFailed};
pub const ReadError = BackendError || error{ InvalidRunState, RunNotFound, InvalidInput, LineageLimit, Compacted };
pub const Status = run_store.RunStatus;
pub const maximum_list_runs = 500;
pub const maximum_events = 500;
pub const maximum_stack = 32;
pub const maximum_trace_events = 4096;
pub const maximum_scan_bytes = 32 * 1024 * 1024;
pub const maximum_value_bytes = 16 * 1024;
pub const maximum_source_bytes = 64 * 1024;
pub const maximum_document_bytes = 8 * 1024 * 1024;

pub const CommandError = struct {
    _tag: []const u8 = "CommandError",
    code: enum { run_not_found, invalid_input, invalid_run_state, persistence_failed, lineage_limit, events_compacted },
    checkpointSeq: ?journal.Seq = null,
};

pub fn Result(comptime T: type) type {
    return union(enum) { ok: T, fail: CommandError };
}

pub const Root = struct {
    runId: []const u8,
    scriptId: []const u8,
    revision: u32,
    skill: ?[]const u8 = null,
    startedAtMs: i64,
};
pub const Link = struct { parentRunId: []const u8, callLine: ?u32 = null };
pub const Declaration = struct { flow: []const u8, line: u32, endLine: u32 };
pub const CallSite = struct { flow: []const u8, tag: []const u8, line: u32 };
pub const Handler = struct { tag: []const u8, line: u32 };
pub const Source = struct {
    text: []const u8,
    declarations: []const Declaration = &.{},
    calls: []const CallSite = &.{},
    handlers: []const Handler = &.{},
};

/// Metadata is scoped to the debugger host. It only supplies saved read
/// projections, including source positions from the host's language frontend.
/// Callback output lives in the supplied arena.
pub const Catalog = struct {
    context: ?*const anyopaque,
    /// Newest metadata records first, filtered before applying the limit.
    roots: *const fn (?*const anyopaque, std.mem.Allocator, std.Io, ?[]const u8, usize) BackendError![]const Root,
    root: *const fn (?*const anyopaque, std.mem.Allocator, std.Io, []const u8) BackendError!?Root,
    parent: *const fn (?*const anyopaque, std.mem.Allocator, std.Io, []const u8) BackendError!?Link,
    source: *const fn (?*const anyopaque, std.mem.Allocator, std.Io, []const u8, u32) BackendError!?Source,
};

pub const ListRequest = struct { script: ?[]const u8 = null, limit: ?f64 = null };
pub const ShowRequest = struct { run: []const u8, afterSeq: ?journal.Seq = null, limit: usize = maximum_events };
pub const RunSummary = struct {
    runId: []const u8,
    scriptId: []const u8,
    revision: u32,
    skill: ?[]const u8,
    status: Status,
    createdAtMs: i64,
    finishedAtMs: ?i64,
};
pub const RunList = struct { runs: []const RunSummary };
pub const Failure = struct { code: []const u8, message: []const u8, step: ?[]const u8, attempts: ?u64 };
pub const Frame = struct { runId: []const u8, flow: []const u8, status: Status, line: ?u32, callLine: ?u32 };
pub const Event = struct { seq: journal.Seq, type: []const u8, atMs: u64, text: []const u8 };
pub const SourceView = struct { text: []const u8, line: ?u32, endLine: ?u32 };

pub const Step = struct {
    nodeId: []const u8,
    kind: enum { action, child },
    tag: []const u8,
    status: enum { pending, running, completed, failed, waiting, skipped, cancelled },
    line: ?u32 = null,
    handlerLine: ?u32 = null,
    childRunId: ?[]const u8 = null,
    scheduledAtMs: u64,
    settledAtMs: ?u64 = null,
    output: ?[]const u8 = null,
    attempts: []const Attempt = &.{},
};
pub const Attempt = struct {
    attempt: u64,
    state: []const u8,
    startedAtMs: u64,
    finishedAtMs: ?u64,
    @"error": ?[]const u8,
    outcome: ?[]const u8,
};
pub const EventPage = struct { afterSeq: ?journal.Seq, nextSeq: ?journal.Seq, hasMore: bool, historyStartSeq: ?journal.Seq };
pub const RunView = struct {
    runId: []const u8,
    rootRunId: []const u8,
    scriptId: []const u8,
    revision: u32,
    skill: ?[]const u8,
    flow: []const u8,
    status: Status,
    createdAtMs: i64,
    startedAtMs: ?i64,
    finishedAtMs: ?i64,
    input: []const u8,
    result: ?[]const u8,
    failure: ?Failure,
    stack: []const Frame,
    steps: []const Step,
    source: SourceView,
    events: []const Event,
    journal: EventPage,
    traceIncomplete: bool,
};

pub fn validId(text: []const u8) bool {
    if (text.len == 0 or text.len > 1024 or !std.unicode.utf8ValidateSlice(text)) return false;
    for (text) |byte| if (byte < 32 or byte == 127) return false;
    return true;
}
