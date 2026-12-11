//! The Smithers queue state wire shape and native checkpoint validation.
const std = @import("std");
const model = @import("model.zig");
const Allocator = std.mem.Allocator;

const Native = model.State;
const Encoded = struct {
    main: model.Tree,
    changes: []const model.Change,
    runs: []const model.Run,
    nextRun: model.Id,
    nextSeq: model.Natural,
    landed: []const model.Landing,
    history: []const model.Sample,
    pushing: ?model.Id,

    fn from(state: Native) Encoded {
        return .{
            .main = state.main,
            .changes = state.changes,
            .runs = state.runs,
            .nextRun = state.next_run,
            .nextSeq = state.next_seq,
            .landed = state.landed,
            .history = state.history,
            .pushing = state.pushing,
        };
    }

    fn native(value: Encoded) Native {
        return .{
            .main = value.main,
            .changes = value.changes,
            .runs = value.runs,
            .next_run = value.nextRun,
            .next_seq = value.nextSeq,
            .landed = value.landed,
            .history = value.history,
            .pushing = value.pushing,
        };
    }
};

pub const max_bytes = 32 * 1024 * 1024;

pub const Snapshot = struct {
    parsed: std.json.Parsed(Encoded),
    state: Native,

    pub fn deinit(snapshot: *Snapshot) void {
        snapshot.parsed.deinit();
        snapshot.* = undefined;
    }
};

pub fn encode(allocator: Allocator, state: Native) model.Error![]u8 {
    try validate(allocator, state);
    const bytes = try std.json.Stringify.valueAlloc(allocator, Encoded.from(state), .{});
    errdefer allocator.free(bytes);
    if (bytes.len > max_bytes) return error.InvalidState;
    return bytes;
}

pub fn decode(allocator: Allocator, bytes: []const u8) model.Error!Snapshot {
    if (bytes.len > max_bytes or !std.unicode.utf8ValidateSlice(bytes)) return error.InvalidState;
    const parsed = std.json.parseFromSlice(Encoded, allocator, bytes, .{ .allocate = .alloc_always }) catch |err| {
        return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            else => error.InvalidState,
        };
    };
    errdefer parsed.deinit();
    const state = parsed.value.native();
    try validate(allocator, state);
    return .{ .parsed = parsed, .state = state };
}

pub fn validConfig(config: model.Config) bool {
    if (config.max_attempts > model.max_safe or config.default_duration > model.max_safe) return false;
    if (config.max_batch > model.max_safe or config.max_runs > model.max_safe or config.window > model.max_safe) {
        return false;
    }
    for (config.required) |check| if (check > model.max_safe) return false;
    return true;
}

pub fn validate(allocator: Allocator, state: Native) model.Error!void {
    if (state.next_run > model.max_safe or state.next_seq > model.max_safe) return error.InvalidState;
    if (state.pushing) |id| if (id >= state.next_run) return error.InvalidState;
    var ids: std.AutoHashMapUnmanaged(model.Id, void) = .empty;
    defer ids.deinit(allocator);
    var sequences: std.AutoHashMapUnmanaged(model.Id, void) = .empty;
    defer sequences.deinit(allocator);
    for (state.changes) |change| {
        if (change.id > model.max_safe or change.seq >= state.next_seq or change.priority > model.max_safe or
            change.rev > model.max_safe or change.attempts > model.max_safe) return error.InvalidState;
        try addUnique(allocator, &ids, change.id);
        try addUnique(allocator, &sequences, change.seq);
        switch (change.status) {
            .fixing => |id| if (id >= state.next_run) return error.InvalidState,
            .unmergeable => |reason| {
                if (reason.detail.len == 0 or !std.unicode.utf8ValidateSlice(reason.detail) or
                    reason.attempts != change.attempts) return error.InvalidState;
                for (reason.failures) |check| if (check > model.max_safe) return error.InvalidState;
            },
            else => {},
        }
    }
    ids.clearRetainingCapacity();
    try validateTree(allocator, &ids, .{ .batch = state.main });
    ids.clearRetainingCapacity();
    var entries: std.AutoHashMapUnmanaged(model.Id, void) = .empty;
    defer entries.deinit(allocator);
    for (state.runs) |run| {
        if (run.id >= state.next_run or run.batch.len == 0) return error.InvalidState;
        try addUnique(allocator, &ids, run.id);
        try validateTree(allocator, &entries, run.parts());
        try validateChecks(allocator, &entries, run.results);
    }
    for (state.landed) |landing| {
        if (landing.batch.len == 0 or landing.run > model.max_safe or
            (!landing.foreign and landing.run >= state.next_run)) return error.InvalidState;
        try validateTree(allocator, &entries, .{ .base = landing.base, .batch = landing.batch });
        try validateChecks(allocator, &entries, landing.results);
    }
    for (state.history) |sample| {
        if (sample.check > model.max_safe or sample.duration > model.max_safe) return error.InvalidState;
    }
}

fn validateTree(
    allocator: Allocator,
    ids: *std.AutoHashMapUnmanaged(model.Id, void),
    tree: model.Parts,
) model.Error!void {
    ids.clearRetainingCapacity();
    for (0..tree.len()) |index| {
        const part = tree.at(index);
        if (part.id > model.max_safe or part.rev > model.max_safe) return error.InvalidState;
        try addUnique(allocator, ids, part.id);
    }
}

fn validateChecks(
    allocator: Allocator,
    ids: *std.AutoHashMapUnmanaged(model.Id, void),
    results: []const model.Result,
) model.Error!void {
    ids.clearRetainingCapacity();
    for (results) |item| {
        if (item.check > model.max_safe) return error.InvalidState;
        try addUnique(allocator, ids, item.check);
    }
}

fn addUnique(
    allocator: Allocator,
    ids: *std.AutoHashMapUnmanaged(model.Id, void),
    id: model.Id,
) model.Error!void {
    const record = try ids.getOrPut(allocator, id);
    if (record.found_existing) return error.InvalidState;
}
