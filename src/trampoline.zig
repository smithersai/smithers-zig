//! Stable round identities and a restartable lineage driver.
const std = @import("std");
const canonical = @import("canonical.zig");
const crypto = @import("crypto.zig");
const storage = @import("engine_store.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const max_safe = (1 << 53) - 1;

pub const InvalidRound = error{InvalidRound};
pub const Error = storage.StoreError || InvalidRound || error{
    DeadlineExceeded,
    MaxRoundsExceeded,
    FlowNotRegistered,
    LineageConflict,
    LineageNotFound,
    InvalidLineage,
    StaleWait,
};

pub const RootExecutionId = struct { value: []const u8 };
pub const JournalLineageId = struct {
    bytes: []u8,

    pub fn root(allocator: Allocator, id: []const u8) Error!JournalLineageId {
        if (!validText(id)) return error.InvalidRound;
        const tuple = try std.json.Stringify.valueAlloc(allocator, [1][]const u8{id}, .{});
        defer allocator.free(tuple);
        return .{ .bytes = try std.mem.concat(allocator, u8, &.{ "smithers-journal-lineage/v1:", tuple }) };
    }
};

pub const Round = struct {
    root: RootExecutionId,
    ordinal: u64 = 0,

    pub fn initial(id: []const u8) InvalidRound!Round {
        if (!validText(id)) return error.InvalidRound;
        return .{ .root = .{ .value = id } };
    }

    pub fn executionId(round: Round, allocator: Allocator, digest: crypto.Digest) Error![]u8 {
        if (!validText(round.root.value) or round.ordinal > max_safe) return error.InvalidRound;
        if (round.ordinal == 0) return allocator.dupe(u8, round.root.value);
        const tuple = try std.json.Stringify.valueAlloc(allocator, .{ "flow-round/v2", round.root.value, round.ordinal }, .{});
        defer allocator.free(tuple);
        const hash = digest.digest(tuple) catch return error.InvalidRound;
        return allocator.dupe(u8, &hash);
    }

    pub fn next(round: Round, max_rounds: ?u64) Error!Round {
        if (!validText(round.root.value) or round.ordinal >= max_safe) return error.InvalidRound;
        if (max_rounds) |limit| {
            if (limit == 0 or limit > max_safe) return error.InvalidRound;
            if (round.ordinal + 1 >= limit) return error.MaxRoundsExceeded;
        }
        return .{ .root = round.root, .ordinal = round.ordinal + 1 };
    }
};

pub const Waiting = struct { reason: []const u8, token: ?[]const u8 = null, wake_at_ms: ?i64 = null };
pub const Ceiling = []const []const u8;

pub const Outcome = union(enum) {
    running,
    done: Json,
    to: struct { flow: []const u8, payload: Json, ceilings: ?[]const Ceiling = null },
    park: Waiting,
    failed: Json,
};

pub const Status = enum { running, suspended, completed, failed };

pub const Options = struct {
    execution_id: []const u8,
    flow: []const u8,
    payload: Json,
    max_rounds: ?u64 = null,
    deadline_ms: ?i64 = null,
    ceilings: []const Ceiling = &.{},
};

pub const Request = struct {
    id: []const u8,
    round: Round,
    flow: []const u8,
    payload: Json,
    ceilings: []const Ceiling,
    deadline_at_ms: ?i64,
    wake_value: ?Json,
    wake_token: ?[]const u8,
};

/// The round runner owns admission and replay for the stable execution ID in each request.
pub const Driver = struct {
    context: ?*anyopaque,
    advance: *const fn (?*anyopaque, Allocator, std.Io, Request) Error!Outcome,
};

pub const Clock = struct {
    context: ?*anyopaque,
    now_ms: *const fn (?*anyopaque, std.Io) i64,
};

pub const State = struct {
    version: u8 = 1,
    root: []const u8,
    origin: []const u8,
    admission: []const u8,
    round: u64 = 0,
    flow: []const u8,
    payload: Json,
    ceilings: []const Ceiling,
    max_rounds: ?u64,
    deadline_at_ms: ?i64,
    status: Status = .running,
    waiting: ?Waiting = null,
    wake_value: Json = .null,
    wake_token: ?[]const u8 = null,
    woken: bool = false,
    value: Json = .null,
};

pub const Read = struct {
    revision: u64,
    parsed: std.json.Parsed(State),

    pub fn deinit(read: *Read) void {
        read.parsed.deinit();
        read.* = undefined;
    }
};

pub const Runtime = struct {
    allocator: Allocator,
    io: std.Io,
    store: storage.Store,
    digest: crypto.Digest,
    driver: Driver,
    clock: Clock,

    pub fn start(runtime: Runtime, options: Options) Error!Status {
        _ = try Round.initial(options.execution_id);
        if (!validText(options.flow) or !validCeilings(options.ceilings)) return error.InvalidLineage;
        if (options.max_rounds) |limit| if (limit == 0 or limit > max_safe) return error.InvalidRound;
        try validate(runtime.allocator, options.payload);
        const deadline = if (options.deadline_ms) |duration| try runtime.deadlineFrom(duration) else null;
        const identity = try runtime.admissionDigest(options);
        const state: State = .{
            .root = options.execution_id,
            .origin = options.flow,
            .admission = &identity,
            .flow = options.flow,
            .payload = options.payload,
            .max_rounds = options.max_rounds,
            .deadline_at_ms = deadline,
            .ceilings = options.ceilings,
        };
        runtime.persist(null, state) catch |err| switch (err) {
            error.RevisionConflict => {
                var saved = try runtime.poll(options.execution_id);
                defer saved.deinit();
                if (!same(saved.parsed.value.admission, &identity)) return error.LineageConflict;
                return saved.parsed.value.status;
            },
            else => |other| return other,
        };
        return .running;
    }

    pub fn poll(runtime: Runtime, root: []const u8) Error!Read {
        const address = try runtime.key(root);
        var snapshot = (try runtime.store.load(runtime.allocator, runtime.io, &address)) orelse return error.LineageNotFound;
        defer snapshot.deinit(runtime.allocator);
        const parsed = std.json.parseFromSlice(State, runtime.allocator, snapshot.bytes, .{
            .allocate = .alloc_always,
        }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidLineage,
        };
        errdefer parsed.deinit();
        const state = parsed.value;
        if (state.version != 1 or !same(state.root, root) or state.round > max_safe or
            (state.status == .suspended) != (state.waiting != null)) return error.InvalidLineage;
        return .{ .revision = snapshot.revision, .parsed = parsed };
    }

    /// Advances at most one round transition and persists its successor before handing it to a driver.
    pub fn advance(runtime: Runtime, root: []const u8) Error!Status {
        var stored = try runtime.poll(root);
        defer stored.deinit();
        const state = &stored.parsed.value;
        if (state.status == .completed or state.status == .failed) return state.status;
        const now = try runtime.clockNow();
        if (state.deadline_at_ms) |at| if (now >= at) {
            state.status = .failed;
            state.waiting = null;
            state.value = .{ .string = "deadline_exceeded" };
            try runtime.persist(stored.revision, state.*);
            return .failed;
        };
        if (state.waiting) |waiting| {
            const due = waiting.wake_at_ms orelse return .suspended;
            if (now < due) return .suspended;
        }

        const arena = stored.parsed.arena.allocator();
        const round: Round = .{ .root = .{ .value = root }, .ordinal = state.round };
        const id = try round.executionId(arena, runtime.digest);
        const result = try runtime.driver.advance(runtime.driver.context, arena, runtime.io, .{
            .id = id,
            .round = round,
            .flow = state.flow,
            .payload = state.payload,
            .ceilings = state.ceilings,
            .deadline_at_ms = state.deadline_at_ms,
            .wake_value = if (state.woken) state.wake_value else null,
            .wake_token = state.wake_token,
        });
        if (result == .running) {
            if (state.status == .suspended) {
                state.status = .running;
                state.waiting = null;
                try runtime.persist(stored.revision, state.*);
            }
            return .running;
        }
        try settle(arena, state, round, result);
        try runtime.persist(stored.revision, state.*);
        return state.status;
    }

    pub fn wake(runtime: Runtime, root: []const u8, token: []const u8, value: Json) Error!void {
        var stored = try runtime.poll(root);
        defer stored.deinit();
        const state = &stored.parsed.value;
        const wait = state.waiting orelse return error.StaleWait;
        const expected = wait.token orelse return error.StaleWait;
        if (!same(token, expected)) return error.StaleWait;
        try validate(runtime.allocator, value);
        state.status = .running;
        state.waiting = null;
        state.woken = true;
        state.wake_value = value;
        state.wake_token = token;
        try runtime.persist(stored.revision, state.*);
    }

    fn admissionDigest(runtime: Runtime, options: Options) Error![64]u8 {
        // Typed declarations put their fields in a fixed order and payload is canonicalized separately.
        const payload = canonical.serialize(runtime.allocator, options.payload) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidLineage,
        };
        defer runtime.allocator.free(payload);
        const framed = try std.json.Stringify.valueAlloc(runtime.allocator, .{
            .flow = options.flow,
            .payload = payload,
            .max_rounds = options.max_rounds,
            .deadline_ms = options.deadline_ms,
            .ceilings = options.ceilings,
        }, .{});
        defer runtime.allocator.free(framed);
        return runtime.digest.digest(framed) catch error.InvalidLineage;
    }

    fn clockNow(runtime: Runtime) Error!i64 {
        const ms = runtime.clock.now_ms(runtime.clock.context, runtime.io);
        if (ms < 0 or ms > max_safe) return error.InvalidLineage;
        return ms;
    }

    fn deadlineFrom(runtime: Runtime, duration: i64) Error!i64 {
        if (duration < 0) return error.InvalidLineage;
        const at = std.math.add(i64, try runtime.clockNow(), duration) catch return error.InvalidLineage;
        return if (at > max_safe) error.InvalidLineage else at;
    }

    fn key(runtime: Runtime, root: []const u8) Error![72]u8 {
        if (!validText(root)) return error.InvalidRound;
        const id = runtime.digest.digest(root) catch return error.InvalidRound;
        return "lineage/".* ++ id;
    }

    fn persist(runtime: Runtime, revision: ?u64, state: State) Error!void {
        const address = try runtime.key(state.root);
        const bytes = try std.json.Stringify.valueAlloc(runtime.allocator, state, .{});
        defer runtime.allocator.free(bytes);
        _ = try runtime.store.commit(runtime.allocator, runtime.io, &address, revision, bytes);
    }
};

fn settle(arena: Allocator, state: *State, round: Round, outcome: Outcome) Error!void {
    state.status = .running;
    state.waiting = null;
    state.woken = false;
    state.wake_value = .null;
    state.wake_token = null;
    switch (outcome) {
        .running => return error.InvalidLineage,
        .done, .failed => |value| {
            try validate(arena, value);
            state.status = if (outcome == .done) .completed else .failed;
            state.value = value;
        },
        .park => |wait| {
            if (!validText(wait.reason) or (wait.wake_at_ms orelse 0) < 0) return error.InvalidLineage;
            state.status = .suspended;
            state.waiting = wait;
        },
        .to => |next| {
            const upcoming = round.next(state.max_rounds) catch |err| switch (err) {
                error.MaxRoundsExceeded => {
                    state.status = .failed;
                    state.value = .{ .string = "max_rounds_exceeded" };
                    return;
                },
                else => |other| return other,
            };
            const ceilings = next.ceilings orelse &[_]Ceiling{&.{}};
            if (!validText(next.flow) or !validCeilings(ceilings)) return error.InvalidLineage;
            try validate(arena, next.payload);
            state.round = upcoming.ordinal;
            state.flow = next.flow;
            state.payload = next.payload;
            state.ceilings = try std.mem.concat(arena, Ceiling, &.{ state.ceilings, ceilings });
        },
    }
}

fn validate(allocator: Allocator, value: Json) Error!void {
    const encoded = canonical.serialize(allocator, value) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidLineage,
    };
    allocator.free(encoded);
}

fn validCeilings(ceilings: []const Ceiling) bool {
    for (ceilings) |ceiling| {
        for (ceiling) |claim| if (!validText(claim)) return false;
    }
    return true;
}

fn validText(text: []const u8) bool {
    return text.len > 0 and std.unicode.utf8ValidateSlice(text);
}

fn same(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}

test "round IDs preserve the caller's root and use the pinned SHA-256 successor tuple" {
    const allocator = std.testing.allocator;
    const first = try Round.initial("root");
    const root = try first.executionId(allocator, .standard);
    defer allocator.free(root);
    try std.testing.expectEqualStrings("root", root);
    try std.testing.expectError(error.MaxRoundsExceeded, first.next(1));
    const next = try first.next(2);
    const id = try next.executionId(allocator, .standard);
    defer allocator.free(id);
    const hash = try crypto.Digest.standard.digestText("[\"flow-round/v2\",\"root\",1]");
    try std.testing.expectEqualStrings(&hash, id);
    const journal = try JournalLineageId.root(allocator, "root");
    defer allocator.free(journal.bytes);
    try std.testing.expectEqualStrings("smithers-journal-lineage/v1:[\"root\"]", journal.bytes);
}

test "a reopened lineage keeps its root budget, deadline, pending token and successor identity" {
    const Harness = struct {
        now: i64 = 200,
        calls: usize = 0,

        fn time(context: ?*anyopaque, _: std.Io) i64 {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            return self.now;
        }

        fn run(context: ?*anyopaque, allocator: Allocator, _: std.Io, req: Request) Error!Outcome {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            self.calls += 1;
            if (req.deadline_at_ms != 1200) return error.InvalidLineage;
            if (req.round.ordinal == 0) {
                if (!same(req.id, "root") or !same(req.flow, "start")) return error.InvalidLineage;
                return .{ .to = .{ .flow = "end", .payload = .{ .integer = 9 } } };
            }
            const expected = try req.round.executionId(allocator, .standard);
            defer allocator.free(expected);
            if (!same(req.id, expected) or !same(req.flow, "end")) return error.InvalidLineage;
            if (req.ceilings.len != 2 or req.ceilings[1].len != 0) return error.InvalidLineage;
            if (req.wake_value == null) return .{ .park = .{ .reason = "approval", .token = "permit" } };
            if (req.wake_value.? != .null) return error.InvalidLineage;
            return .{ .done = req.payload };
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const backend: storage.FileStore = .{ .directory = tmp.dir, .digest = .standard };
    var harness: Harness = .{};
    var rt: Runtime = .{
        .allocator = allocator,
        .io = io,
        .store = backend.service(),
        .digest = .standard,
        .driver = .{ .context = &harness, .advance = Harness.run },
        .clock = .{ .context = &harness, .now_ms = Harness.time },
    };
    const start: Options = .{
        .execution_id = "root",
        .flow = "start",
        .payload = .null,
        .max_rounds = 2,
        .deadline_ms = 1000,
        .ceilings = &.{&.{"fs:read:test"}},
    };
    try std.testing.expectEqual(.running, try rt.start(start));
    try std.testing.expectEqual(.running, try rt.advance("root"));
    try std.testing.expectEqual(.suspended, try rt.advance("root"));
    const reopened: storage.FileStore = .{ .directory = tmp.dir, .digest = .standard };
    rt.store = reopened.service();
    harness.now += 100;
    try std.testing.expectEqual(.suspended, try rt.start(start));
    try std.testing.expectEqual(.suspended, try rt.advance("root"));
    try std.testing.expectError(error.StaleWait, rt.wake("root", "bad", .null));
    try rt.wake("root", "permit", .null);
    try std.testing.expectEqual(.completed, try rt.advance("root"));
    try std.testing.expectEqual(.completed, try rt.advance("root"));
    var finished = try rt.poll("root");
    defer finished.deinit();
    try std.testing.expectEqual(@as(i64, 9), finished.parsed.value.value.integer);
    try std.testing.expectEqual(@as(usize, 3), harness.calls);
}
