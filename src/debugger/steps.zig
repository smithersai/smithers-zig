//! Bounded journal fold for debugger node and attempt evidence.
const std = @import("std");
const model = @import("model.zig");
const present = @import("presentation.zig");
const journal = @import("../journal.zig");

const Allocator = std.mem.Allocator;
const Json = present.Json;
const Step = model.Step;
const Attempt = model.Attempt;
const Draft = struct {
    node: []const u8,
    kind: ?@FieldType(Step, "kind") = null,
    action: ?[]const u8,
    status: StepStatus = .running,
    opened: u64,
    closed: ?u64 = null,
    child: ?[]const u8 = null,
    output: ?[]const u8 = null,
    digests: []const []const u8 = &.{},
};
const StepStatus = @FieldType(Step, "status");

pub const event_types: []const []const u8 = &.{
    present.node_scheduled,
    present.node_settled,
    present.attempt_started,
    present.attempt_finished,
    journal.engine_event.attempt_event_type,
};
const Group = std.ArrayList(Attempt);

/// The fold's work allocations live in the trace arena, while every returned
/// field is copied to the result arena before the trace arena ends.
pub const Fold = struct {
    drafts: std.ArrayList(Draft) = .empty,
    attempts: std.StringHashMapUnmanaged(Group) = .empty,
    open_nodes: std.StringHashMapUnmanaged(usize) = .empty,

    pub fn add(fold: *Fold, arena: Allocator, scratch: Allocator, redactor: journal.Redactor, row: journal.Entry) model.HostError!void {
        const parsed = (try present.parse(scratch, row.payload_json)) orelse return;
        defer parsed.deinit();
        const body = parsed.value;
        if (equal(row.event_type, present.node_scheduled)) return fold.scheduled(arena, row, body);
        if (equal(row.event_type, present.node_settled)) return fold.settled(arena, scratch, redactor, row, body);
        if (equal(row.event_type, present.attempt_started) or equal(row.event_type, present.attempt_finished) or
            equal(row.event_type, journal.engine_event.attempt_event_type))
            return fold.recordAttempt(arena, scratch, redactor, row, body);
    }

    fn scheduled(fold: *Fold, arena: Allocator, row: journal.Entry, body: Json) Allocator.Error!void {
        const node = present.text(body, "nodeId") orelse return;
        if (!present.validCode(node)) return;
        const label = present.text(body, "kind") orelse return;
        const action = safeLabel(body, "action");
        if (fold.open_nodes.get(node)) |index| {
            if (action) |tag| fold.drafts.items[index].action = try arena.dupe(u8, tag);
            return;
        }
        const owned = try arena.dupe(u8, node);
        try fold.open_nodes.put(arena, owned, fold.drafts.items.len);
        try fold.drafts.append(arena, .{
            .node = owned,
            .kind = if (equal(label, "ActionCall")) .action else if (equal(label, "FlowCall")) .child else null,
            .action = try duplicate(arena, action),
            .opened = row.emitted_at_ms,
        });
    }

    fn settled(fold: *Fold, arena: Allocator, scratch: Allocator, redactor: journal.Redactor, row: journal.Entry, body: Json) model.HostError!void {
        const node = present.text(body, "nodeId") orelse return;
        if (!present.validCode(node)) return;
        const label = present.text(body, "outcome") orelse return;
        const status: StepStatus = if (equal(label, "built") or equal(label, "clean"))
            .completed
        else if (equal(label, "failed"))
            .failed
        else if (equal(label, "deferred"))
            .waiting
        else if (equal(label, "skipped"))
            .skipped
        else
            return;
        // An unseen scheduling entry may have been compacted. Its kind
        // cannot be reconstructed from a settlement alone.
        const index = (fold.open_nodes.fetchRemove(node) orelse return).value;
        const draft = &fold.drafts.items[index];
        if (safeLabel(body, "action")) |action| draft.action = try arena.dupe(u8, action);
        const child = present.text(body, "childExecutionId");
        if (child) |id| if (model.validId(id)) {
            draft.child = try arena.dupe(u8, id);
        };
        draft.status = status;
        draft.closed = row.emitted_at_ms;
        const digests = present.field(body, "stepKeyDigests");
        if (digests == .array and digests.array.items.len <= 64) {
            var keys: std.ArrayList([]const u8) = .empty;
            for (digests.array.items) |key| {
                if (key != .string or !present.validCode(key.string)) continue;
                try keys.append(arena, try arena.dupe(u8, key.string));
            }
            draft.digests = keys.items;
        }
        const result = present.field(body, "result");
        if (present.text(result, "preview")) |raw| {
            const truncated = present.field(result, "truncated");
            if (truncated == .bool and !truncated.bool) {
                if (try present.parse(scratch, raw)) |parsed| {
                    defer parsed.deinit();
                    if (status == .failed) {
                        const code = (try present.closedCode(scratch, scratch, redactor, present.code(parsed.value))) orelse "failed";
                        draft.output = try std.json.Stringify.valueAlloc(arena, .{ .failure = code }, .{});
                    } else {
                        draft.output = try present.preview(arena, scratch, redactor, parsed.value);
                    }
                } else draft.output = present.withheld;
            } else draft.output = present.withheld;
        }
    }

    fn recordAttempt(fold: *Fold, arena: Allocator, scratch: Allocator, redactor: journal.Redactor, row: journal.Entry, body: Json) model.HostError!void {
        const digest = safeLabel(body, "stepKeyDigest") orelse return;
        const attempt = present.quantity(body, "attempt") orelse return;
        const native = equal(row.event_type, journal.engine_event.attempt_event_type);
        if (native and (present.quantity(body, "version") != 2 or !equal(present.text(body, "executionId") orelse return, row.run_id))) return;
        const lifecycle = if (native) present.field(body, "lifecycle") else body;
        const state = safeLabel(lifecycle, "state") orelse if (equal(row.event_type, present.attempt_started)) "running" else return;
        const ended = equal(row.event_type, present.attempt_finished) or (native and (equal(state, "failed") or equal(state, "succeeded")));
        const result = if (native) present.field(lifecycle, "result") else present.field(lifecycle, "outcome");
        const failure = present.field(lifecycle, "error");
        const group = try fold.attempts.getOrPut(arena, digest);
        if (!group.found_existing) {
            group.key_ptr.* = try arena.dupe(u8, digest);
            group.value_ptr.* = .empty;
        }
        const entries = group.value_ptr;
        for (entries.items) |*entry| {
            if (entry.attempt != attempt or entry.finishedAtMs != null) continue;
            if (ended) {
                entry.state = try arena.dupe(u8, state);
                entry.finishedAtMs = present.quantity(lifecycle, "finishedAtMs") orelse row.emitted_at_ms;
                entry.@"error" = try attemptCode(arena, scratch, redactor, state, failure, result);
                entry.outcome = if (result == .null) null else try present.preview(arena, scratch, redactor, result);
            }
            return;
        }
        for (entries.items) |entry| if (entry.attempt == attempt) return;
        try entries.append(arena, .{
            .attempt = attempt,
            .state = try arena.dupe(u8, state),
            .startedAtMs = present.quantity(lifecycle, "startedAtMs") orelse row.emitted_at_ms,
            .finishedAtMs = if (ended) present.quantity(lifecycle, "finishedAtMs") orelse row.emitted_at_ms else null,
            .@"error" = try attemptCode(arena, scratch, redactor, state, failure, result),
            .outcome = if (result == .null) null else try present.preview(arena, scratch, redactor, result),
        });
    }

    pub fn project(fold: Fold, output: Allocator, arena: Allocator, run: model.Status, flow: []const u8, source: model.Source) Allocator.Error![]const Step {
        var active: usize = 0;
        var attempts = fold.attempts.valueIterator();
        while (attempts.next()) |group| {
            for (group.items) |attempt| if (attempt.finishedAtMs == null) {
                active += 1;
            };
        }
        var steps: std.ArrayList(Step) = .empty;
        var seen: std.StringHashMapUnmanaged(usize) = .empty;
        var claimed: std.StringHashMapUnmanaged(void) = .empty;
        for (fold.drafts.items) |draft| {
            const kind = draft.kind orelse continue;
            const action = draft.action orelse continue;
            if (equal(draft.node, "root")) continue;
            const next = try seen.getOrPut(arena, action);
            if (!next.found_existing) next.value_ptr.* = 0;
            const line = nthCall(source, flow, action, next.value_ptr.*);
            next.value_ptr.* += 1;
            var observed: std.ArrayList(Attempt) = .empty;
            for (draft.digests) |digest| {
                const group = fold.attempts.get(digest) orelse continue;
                const unique = try claimed.getOrPut(arena, digest);
                if (unique.found_existing) continue;
                for (group.items) |attempt| {
                    if (attempt.finishedAtMs != null) try observed.append(output, try copyAttempt(output, attempt));
                }
            }
            const latest = if (observed.items.len == 0) null else observed.items[observed.items.len - 1].outcome;
            var started = if (kind == .child) draft.child != null else observed.items.len != 0;
            if (!started and kind == .action and draft.status == .running and active > 0) {
                active -= 1;
                started = true;
            }
            var status = draft.status;
            if (status == .running or status == .waiting) {
                switch (run) {
                    .completed => status = if (started) .completed else .skipped,
                    .failed => status = if (started) .failed else .skipped,
                    .cancelled => status = if (started) .cancelled else .skipped,
                    else => if (!started) {
                        status = .pending;
                    },
                }
            }
            try steps.append(output, .{
                .nodeId = try output.dupe(u8, draft.node),
                .kind = if (kind == .action) .action else .child,
                .tag = try output.dupe(u8, action),
                .status = status,
                .scheduledAtMs = draft.opened,
                .settledAtMs = draft.closed,
                .line = line,
                .handlerLine = handlerLine(source, action),
                .childRunId = try duplicate(output, draft.child),
                .output = if (latest) |text| text else try duplicate(output, draft.output),
                .attempts = try observed.toOwnedSlice(output),
            });
        }
        std.mem.sort(Step, steps.items, {}, earlier);
        return steps.toOwnedSlice(output);
    }
};

fn attemptCode(arena: Allocator, scratch: Allocator, redactor: journal.Redactor, state: []const u8, failure: Json, result: Json) model.HostError!?[]const u8 {
    if (!equal(state, "failed") and failure == .null) return null;
    const label = if (failure == .string and present.validCode(failure.string)) failure.string else present.code(if (failure == .null) result else failure);
    return (try present.closedCode(arena, scratch, redactor, label)) orelse "failed";
}

fn copyAttempt(allocator: Allocator, attempt: Attempt) Allocator.Error!Attempt {
    var copy = attempt;
    copy.state = try allocator.dupe(u8, attempt.state);
    copy.@"error" = try duplicate(allocator, attempt.@"error");
    copy.outcome = try duplicate(allocator, attempt.outcome);
    return copy;
}

fn nthCall(source: model.Source, flow: []const u8, action: []const u8, index: usize) ?u32 {
    var first: ?u32 = null;
    var count: usize = 0;
    for (source.calls) |site| {
        if (!equal(site.flow, flow) or !equal(site.tag, action)) continue;
        if (count == index) return site.line;
        if (first == null) first = site.line;
        count += 1;
    }
    return first;
}

fn handlerLine(source: model.Source, tag: []const u8) ?u32 {
    for (source.handlers) |item| if (equal(item.tag, tag)) return item.line;
    return null;
}

fn earlier(_: void, left: Step, right: Step) bool {
    const left_line = left.line orelse 0;
    const right_line = right.line orelse 0;
    if (left_line != right_line) return left_line < right_line;
    return left.scheduledAtMs < right.scheduledAtMs;
}

fn safeLabel(value: Json, field: []const u8) ?[]const u8 {
    const label = present.text(value, field) orelse return null;
    return if (present.validCode(label)) label else null;
}

fn duplicate(allocator: Allocator, text: ?[]const u8) Allocator.Error!?[]const u8 {
    return if (text) |value| try allocator.dupe(u8, value) else null;
}

fn equal(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}
