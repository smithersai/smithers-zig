//! The guarded transition function over immutable queue snapshots.
const std = @import("std");
const model = @import("model.zig");
const Allocator = std.mem.Allocator;
const Id = model.Id;
const State = model.State;
const Config = model.Config;
const Change = model.Change;
const Part = model.Part;
const Run = model.Run;

pub const exhausted_detail = "still failing after every allowed fix attempt";

pub fn answered(results: []const model.Result, check: Id) bool {
    for (results) |result| if (result.check == check) return true;
    return false;
}

pub fn passed(results: []const model.Result, check: Id) bool {
    for (results) |result| if (result.check == check and result.verdict == .pass) return true;
    return false;
}

pub fn failed(results: []const model.Result) bool {
    for (results) |result| if (result.verdict == .fail) return true;
    return false;
}

pub fn complete(config: Config, results: []const model.Result) bool {
    for (config.required) |check| if (!answered(results, check)) return false;
    return true;
}

pub fn green(config: Config, results: []const model.Result) bool {
    if (config.required.len == 0 or failed(results)) return false;
    for (config.required) |check| if (!passed(results, check)) return false;
    return true;
}

pub fn pending(config: Config, run: Run) bool {
    return !failed(run.results) and !complete(config, run.results);
}

pub fn pendingCount(config: Config, state: State) usize {
    var count: usize = 0;
    for (state.runs) |run| count += @intFromBool(pending(config, run));
    return count;
}

pub fn precedes(_: void, first: Change, second: Change) bool {
    if (first.priority != second.priority) return first.priority > second.priority;
    return first.seq < second.seq;
}

pub fn ready(arena: Allocator, state: State) Allocator.Error![]Change {
    var count: usize = 0;
    for (state.changes) |change| count += @intFromBool(change.status == .queued);
    const result = try arena.alloc(Change, count);
    var index: usize = 0;
    for (state.changes) |change| {
        if (change.status != .queued) continue;
        result[index] = change;
        index += 1;
    }
    std.mem.sort(Change, result, {}, precedes);
    return result;
}

pub fn findChange(state: State, id: Id) ?usize {
    for (state.changes, 0..) |entry, index| if (entry.id == id) return index;
    return null;
}

pub fn runIndex(state: State, id: Id) ?usize {
    for (state.runs, 0..) |entry, index| if (entry.id == id) return index;
    return null;
}

pub fn findRun(state: State, id: Id) ?Run {
    return if (runIndex(state, id)) |index| state.runs[index] else null;
}

pub fn live(state: State, run: Run) ?model.Parts {
    const candidate = run.parts();
    if (!candidate.startsWith(.{ .batch = state.main }) or candidate.len() <= state.main.len) return null;
    const added = candidate.suffix(state.main.len);
    for (0..added.len()) |index| {
        const entry = added.at(index);
        const offset = findChange(state, entry.id) orelse return null;
        const change = state.changes[offset];
        if (change.status != .queued or change.rev != entry.rev) return null;
    }
    return added;
}

pub fn pushingRun(state: State) ?Run {
    const run = findRun(state, state.pushing orelse return null) orelse return null;
    return if (live(state, run) != null) run else null;
}

pub fn testsTree(state: State, candidate: model.Parts) bool {
    for (state.runs) |run| if (run.parts().same(candidate)) return true;
    return false;
}

pub fn failures(arena: Allocator, results: []const model.Result) Allocator.Error![]Id {
    var count: usize = 0;
    for (results) |result| count += @intFromBool(result.verdict == .fail);
    const values = try arena.alloc(Id, count);
    var index: usize = 0;
    for (results) |result| {
        if (result.verdict != .fail) continue;
        values[index] = result.check;
        index += 1;
    }
    return values;
}

pub fn failuresOf(arena: Allocator, state: State, change: Change) Allocator.Error![]const Id {
    if (change.status != .fixing) return &.{};
    const run = findRun(state, change.status.fixing) orelse return &.{};
    return failures(arena, run.results);
}

/// The returned snapshot borrows unchanged data from state and places changes in arena.
pub fn step(arena: Allocator, config: Config, state: State, event: model.Event) model.Error!State {
    return switch (event) {
        .enqueue => |item| enqueue(arena, state, item.id, item.priority),
        .withdraw => |id| withdraw(arena, state, id),
        .result => |item| recordResult(arena, config, state, item),
        .fixed => |item| fixed(arena, state, item.id, item.attempt),
        .gave_up => |item| gaveUp(arena, state, item.id, item.attempt, item.detail),
        .foreign => |id| foreign(arena, state, id),
        .start => |count| start(arena, config, state, count),
        .push => |id| push(config, state, id),
        .probe => |id| probe(arena, config, state, id),
        .land => |id| land(arena, config, state, id),
        .blame => |id| blame(arena, config, state, id),
        .cancel => |id| cancel(arena, state, id),
    };
}

pub fn applyAll(arena: Allocator, config: Config, initial: State, events: []const model.Event) model.Error!State {
    var state = initial;
    for (events) |event| state = try step(arena, config, state, event);
    return state;
}

fn enqueue(arena: Allocator, state: State, id: Id, priority: model.Natural) model.Error!State {
    if (findChange(state, id) != null) return state;
    return addingChange(arena, state, id, priority, .queued);
}

fn addingChange(
    arena: Allocator,
    state: State,
    id: Id,
    priority: model.Natural,
    status: model.Status,
) model.Error!State {
    var next = state;
    next.next_seq = try model.increment(state.next_seq);
    next.changes = try append(arena, Change, state.changes, .{
        .id = id,
        .priority = priority,
        .seq = state.next_seq,
        .rev = 0,
        .attempts = 0,
        .status = status,
    });
    return next;
}

fn withdraw(arena: Allocator, state: State, id: Id) Allocator.Error!State {
    const index = findChange(state, id) orelse return state;
    var item = state.changes[index];
    if (item.status.terminal()) return state;
    if (pushingRun(state)) |pushed| {
        for (pushed.batch) |other| if (model.samePart(other, item.part())) return state;
    }
    item.status = .withdrawn;
    return rewrite(arena, state, index, item);
}

fn foreign(arena: Allocator, state: State, id: Id) model.Error!State {
    if (findChange(state, id) != null) return state;
    var next = try addingChange(arena, state, id, 0, .merged);
    next.main = try append(arena, Part, state.main, .{ .id = id, .rev = 0 });
    next.landed = try append(arena, model.Landing, state.landed, .{
        .run = 0,
        .base = state.main,
        .batch = next.main[state.main.len..],
        .results = &.{},
        .foreign = true,
    });
    return next;
}

const Check = @FieldType(model.Event, "result");

fn recordResult(arena: Allocator, config: Config, state: State, info: Check) Allocator.Error!State {
    if (std.mem.indexOfScalar(Id, config.required, info.check) == null) return state;
    const index = runIndex(state, info.run) orelse return state;
    var found = state.runs[index];
    if (answered(found.results, info.check)) return state;
    found.results = try append(arena, model.Result, found.results, .{ .check = info.check, .verdict = info.verdict });
    const runs = try arena.dupe(Run, state.runs);
    runs[index] = found;
    var next = state;
    next.runs = runs;
    next.history = try recordSample(arena, config.window, state.history, info.check, info.duration);
    return next;
}

fn recordSample(
    arena: Allocator,
    window: usize,
    history: []const model.Sample,
    check: Id,
    duration: model.Natural,
) Allocator.Error![]const model.Sample {
    var oldest: ?usize = null;
    var count: usize = 0;
    for (history, 0..) |sample, index| {
        if (sample.check != check) continue;
        if (oldest == null) oldest = index;
        count += 1;
    }
    const fresh: model.Sample = .{ .check = check, .duration = duration };
    if (count < window) return append(arena, model.Sample, history, fresh);
    const remove = oldest orelse return history;
    const result = try arena.alloc(model.Sample, history.len);
    @memcpy(result[0..remove], history[0..remove]);
    @memcpy(result[remove .. result.len - 1], history[remove + 1 ..]);
    result[result.len - 1] = fresh;
    return result;
}

fn fixed(arena: Allocator, state: State, id: Id, attempt: model.Natural) model.Error!State {
    const index = findChange(state, id) orelse return state;
    var item = state.changes[index];
    if (item.status != .fixing or item.attempts != attempt) return state;
    item.rev = try model.increment(item.rev);
    item.seq = state.next_seq;
    item.status = .queued;
    var next = try rewrite(arena, state, index, item);
    next.next_seq = try model.increment(state.next_seq);
    return next;
}

fn gaveUp(arena: Allocator, state: State, id: Id, attempt: model.Natural, detail: []const u8) model.Error!State {
    const index = findChange(state, id) orelse return state;
    var item = state.changes[index];
    if (detail.len == 0 or item.status != .fixing or item.attempts != attempt) return state;
    const evidence = try failuresOf(arena, state, item);
    item.status = .{ .unmergeable = .{
        .kind = .agentVerdict,
        .detail = try arena.dupe(u8, detail),
        .failures = evidence,
        .attempts = attempt,
    } };
    return rewrite(arena, state, index, item);
}

fn start(arena: Allocator, config: Config, state: State, count: usize) model.Error!State {
    if (count == 0 or config.max_runs <= pendingCount(config, state)) return state;
    const waiting = try ready(arena, state);
    defer arena.free(waiting);
    if (count > waiting.len) return state;
    const batch = try arena.alloc(Part, count);
    errdefer arena.free(batch);
    for (waiting[0..count], batch) |change, *entry| entry.* = change.part();
    if (testsTree(state, .{ .base = state.main, .batch = batch })) {
        arena.free(batch);
        return state;
    }
    return addingRun(arena, state, batch);
}

fn probe(arena: Allocator, config: Config, state: State, id: Id) model.Error!State {
    const index = findChange(state, id) orelse return state;
    const change = state.changes[index];
    if (change.status != .queued or config.max_runs <= pendingCount(config, state)) return state;
    const candidate = [1]Part{change.part()};
    if (testsTree(state, .{ .base = state.main, .batch = &candidate })) return state;
    const batch = try arena.dupe(Part, &candidate);
    errdefer arena.free(batch);
    return addingRun(arena, state, batch);
}

fn addingRun(arena: Allocator, state: State, batch: model.Tree) model.Error!State {
    var next = state;
    next.next_run = try model.increment(state.next_run);
    next.runs = try append(arena, Run, state.runs, .{ .id = state.next_run, .base = state.main, .batch = batch });
    return next;
}

fn push(config: Config, state: State, id: Id) State {
    if (pushingRun(state) != null) return state;
    const found = findRun(state, id) orelse return state;
    if (live(state, found) == null or !green(config, found.results)) return state;
    var next = state;
    next.pushing = id;
    return next;
}

fn land(arena: Allocator, config: Config, state: State, id: Id) Allocator.Error!State {
    if (state.pushing != id) return state;
    const index = runIndex(state, id) orelse return state;
    const found = state.runs[index];
    const added = live(state, found) orelse return state;
    if (!green(config, found.results)) return state;
    var next = state;
    next.main = try found.parts().copy(arena);
    const changes = try arena.dupe(Change, state.changes);
    for (0..added.len()) |part_index| {
        const entry = added.at(part_index);
        if (findChange(state, entry.id)) |change_index| changes[change_index].status = .merged;
    }
    next.changes = changes;
    next.runs = try removeRun(arena, state.runs, index);
    next.landed = try append(arena, model.Landing, state.landed, .{
        .run = id,
        .base = state.main,
        .batch = next.main[state.main.len..],
        .results = found.results,
        .foreign = false,
    });
    next.pushing = null;
    return next;
}

fn blame(arena: Allocator, config: Config, state: State, id: Id) model.Error!State {
    const found = findRun(state, id) orelse return state;
    const added = live(state, found) orelse return state;
    if (added.len() != 1 or !failed(found.results)) return state;
    const index = findChange(state, added.at(0).id) orelse return state;
    var item = state.changes[index];
    if (item.attempts < config.max_attempts) {
        item.attempts = try model.increment(item.attempts);
        item.status = .{ .fixing = id };
    } else {
        item.status = .{ .unmergeable = .{
            .kind = .attemptsExhausted,
            .detail = exhausted_detail,
            .failures = try failures(arena, found.results),
            .attempts = item.attempts,
        } };
    }
    return rewrite(arena, state, index, item);
}

fn cancel(arena: Allocator, state: State, id: Id) Allocator.Error!State {
    const index = runIndex(state, id) orelse return state;
    var next = state;
    next.runs = try removeRun(arena, state.runs, index);
    return next;
}

fn removeRun(arena: Allocator, runs: []const Run, index: usize) Allocator.Error![]const Run {
    return std.mem.concat(arena, Run, &.{ runs[0..index], runs[index + 1 ..] });
}

fn rewrite(arena: Allocator, state: State, index: usize, item: Change) Allocator.Error!State {
    const changes = try arena.dupe(Change, state.changes);
    changes[index] = item;
    var next = state;
    next.changes = changes;
    return next;
}

fn append(arena: Allocator, comptime T: type, values: []const T, item: T) Allocator.Error![]const T {
    return std.mem.concat(arena, T, &.{ values, &.{item} });
}
