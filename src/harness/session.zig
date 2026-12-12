//! Resumable native cell sessions over the durable chain and an injected author.
const std = @import("std");
const canonical = @import("../canonical.zig");
const crypto = @import("../crypto.zig");
const engine_store = @import("../engine_store.zig");
const runner = @import("../codemode/runner.zig");
const chain = @import("../codemode/chain.zig");
const cell = @import("cell.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
pub const HarnessError = runner.ScriptFailure || engine_store.StoreError || error{ InvalidRun, InvalidState, InvalidWake, AuthorUnavailable };
pub const ParkCode = @FieldType(@FieldType(runner.Outcome, "park"), "code");
pub const max_wake_bytes = 16 * 1024;
pub const WakeInput = struct { value: Json };

pub const Clock = struct {
    context: ?*anyopaque,
    now: *const fn (?*anyopaque, std.Io) i64,

    pub const standard: Clock = .{ .context = null, .now = nowUtc };

    fn nowUtc(_: ?*anyopaque, io: std.Io) i64 {
        return std.Io.Clock.real.now(io).toMilliseconds();
    }
};

pub const Request = struct {
    id: []const u8,
    frame: u32,
    task: []const u8,
    prior_rejection: ?cell.Rejected,
    tools: []const chain.catalog.Entry,
    remaining_ms: u64,
    wake_input: ?WakeInput = null,
};

pub const Author = struct {
    context: ?*anyopaque,
    /// Hosts replay or deduplicate an authoring request for the same id and frame.
    propose: *const fn (?*anyopaque, Allocator, std.Io, Request) HarnessError!Proposal,
};

pub const Proposal = union(enum) {
    source_reply: []const u8,
    rejected: cell.Rejected,
};

pub const Evaluator = struct {
    context: *const anyopaque,
    run: *const fn (*const anyopaque, Allocator, std.Io, []const u8, u32, runner.Script) runner.ScriptFailure!runner.OwnedOutcome,

    pub fn durableChain(service: *const chain.Chain) Evaluator {
        return .{ .context = service, .run = evaluate };
    }

    fn evaluate(context: *const anyopaque, allocator: Allocator, io: std.Io, id: []const u8, frame: u32, script: runner.Script) runner.ScriptFailure!runner.OwnedOutcome {
        const service: *const chain.Chain = @ptrCast(@alignCast(context));
        return service.runLink(allocator, io, id, frame, script);
    }
};

pub const Limits = struct {
    max_frames: u32 = 100,
    total_ms: u64 = 900_000,
};

pub const Status = enum { awaiting_source, source_admitted, parked, completed, exhausted };
pub const Wait = struct { code: ParkCode, message: []const u8 };

pub const State = struct {
    version: u8 = 1,
    task: []const u8,
    frame: u32 = 0,
    max_frames: u32,
    deadline: i64,
    status: Status = .awaiting_source,
    pending: ?cell.Source = null,
    wait: ?Wait = null,
    last_rejection: ?cell.Rejected = null,
    output: Json = .null,
    wakeInput: ?WakeInput = null,

    pub fn jsonStringify(state: State, writer: *std.json.Stringify) std.Io.Writer.Error!void {
        try writer.beginObject();
        inline for (@typeInfo(State).@"struct".field_names) |field| {
            const value = @field(state, field);
            if (comptime std.mem.eql(u8, field, "wakeInput")) {
                if (value != null) {
                    try writer.objectField(field);
                    try writer.write(value.?);
                }
            } else {
                try writer.objectField(field);
                try writer.write(value);
            }
        }
        try writer.endObject();
    }
};

pub const Progress = struct { status: Status, frame: u32, revision: u64 };
pub const Snapshot = struct {
    document: std.json.Parsed(State),
    revision: u64,

    pub fn deinit(snapshot: *Snapshot) void {
        snapshot.document.deinit();
        snapshot.* = undefined;
    }

    pub fn state(snapshot: *const Snapshot) State {
        return snapshot.document.value;
    }

    fn progress(snapshot: *const Snapshot) Progress {
        const value = snapshot.state();
        return .{ .status = value.status, .frame = value.frame, .revision = snapshot.revision };
    }
};

pub const Session = struct {
    allocator: Allocator,
    io: std.Io,
    digest: crypto.Digest,
    store: engine_store.Store,
    author: Author,
    evaluator: Evaluator,
    catalog: *const chain.catalog.Catalog,
    clock: Clock,

    pub fn start(session: Session, id: []const u8, task: []const u8, limits: Limits) HarnessError!Progress {
        const key = try session.storageId(id);
        if (!validText(task, 64 * 1024) or limits.max_frames == 0 or limits.total_ms == 0 or
            limits.total_ms > std.math.maxInt(i64)) return error.InvalidRun;
        const now = session.clock.now(session.clock.context, session.io);
        if (now < 0) return error.InvalidRun;
        const deadline = std.math.add(i64, now, @intCast(limits.total_ms)) catch return error.InvalidRun;
        const state: State = .{ .task = task, .max_frames = limits.max_frames, .deadline = deadline };
        return session.save(&key, null, state);
    }

    pub fn inspect(session: Session, id: []const u8) HarnessError!?Snapshot {
        const key = try session.storageId(id);
        return session.load(&key);
    }

    /// Advances one frame. The exact source is committed before sandbox dispatch;
    /// an interrupted run resumes that source and its existing tool-call prefix.
    pub fn advance(session: Session, id: []const u8) HarnessError!Progress {
        const key = try session.storageId(id);
        var snapshot = (try session.load(&key)) orelse return error.InvalidRun;
        defer snapshot.deinit();
        var state = snapshot.state();
        var revision = snapshot.revision;
        switch (state.status) {
            .completed, .parked, .exhausted => return snapshot.progress(),
            .awaiting_source, .source_admitted => {},
        }
        const available = session.remaining(state);
        if (available == 0) return session.exhaust(&key, revision, state);

        var arena: std.heap.ArenaAllocator = .init(session.allocator);
        defer arena.deinit();
        const temporary = arena.allocator();
        if (state.pending == null) {
            const authored = try session.author.propose(session.author.context, temporary, session.io, .{
                .id = id,
                .frame = state.frame,
                .task = state.task,
                .prior_rejection = state.last_rejection,
                .tools = session.catalog.entries,
                .remaining_ms = available,
                .wake_input = state.wakeInput,
            });
            const candidate = switch (authored) {
                .source_reply => |text| try cell.extract(temporary, session.digest, text),
                .rejected => |rejected| cell.Extracted{ .rejected = rejected },
            };
            if (candidate == .rejected) return session.reject(&key, revision, state, candidate.rejected);
            state.pending = candidate.source.program;
            state.status = .source_admitted;
            state.last_rejection = null;
            revision = (try session.save(&key, revision, state)).revision;
        }

        if (session.remaining(state) == 0) return session.exhaust(&key, revision, state);
        const source = state.pending orelse return error.InvalidState;
        const script = try runner.Script.make(session.digest, source.text);
        var result = session.evaluator.run(session.evaluator.context, session.allocator, session.io, id, state.frame, script) catch |err| {
            if (err == error.ApprovalRequired) {
                state.status = .parked;
                state.wait = .{ .code = .approval, .message = "A tool call requires approval" };
                state.wakeInput = null;
                return session.save(&key, revision, state);
            }
            const rejection = cell.fromScriptFailure(err) orelse return err;
            return session.reject(&key, revision, state, rejection);
        };
        defer result.deinit();

        state.pending = null;
        state.last_rejection = null;
        state.wakeInput = null;
        state.frame += 1;
        switch (result.value) {
            .done => |value| {
                state.status = .completed;
                state.output = value;
            },
            .park => |park| {
                state.status = .parked;
                state.wait = .{ .code = park.code, .message = park.message };
            },
            .to => |next| {
                if (session.remaining(state) == 0) return session.exhaust(&key, revision, state);
                const check = try runner.Script.make(session.digest, next.text);
                if (!std.mem.eql(u8, &next.digest, &check.digest)) return error.ReplayDivergence;
                state.status = .source_admitted;
                state.pending = try cell.Source.init(temporary, session.digest, next.text);
            },
        }
        return session.save(&key, revision, state);
    }

    /// Wake the exact observation the caller authorized. A late wake cannot
    /// advance a newer park that happens to reuse the same reason.
    pub fn wake(session: Session, id: []const u8, expected_revision: u64, reason: ParkCode) HarnessError!Progress {
        return session.wakeWithInput(id, expected_revision, reason, null);
    }

    pub fn wakeWithInput(session: Session, id: []const u8, expected_revision: u64, reason: ParkCode, input: ?WakeInput) HarnessError!Progress {
        const key = try session.storageId(id);
        var snapshot = (try session.load(&key)) orelse return error.InvalidRun;
        defer snapshot.deinit();
        if (snapshot.revision != expected_revision) return error.RevisionConflict;
        var state = snapshot.state();
        if (state.status != .parked or state.wait.?.code != reason) return error.InvalidWake;
        state.wait = null;
        state.wakeInput = input;
        state.status = if (state.pending == null) .awaiting_source else .source_admitted;
        if (session.remaining(state) == 0) return session.exhaust(&key, snapshot.revision, state);
        return session.save(&key, snapshot.revision, state);
    }

    fn reject(session: Session, id: []const u8, revision: u64, initial: State, rejection: cell.Rejected) HarnessError!Progress {
        var state = initial;
        state.frame += 1;
        state.pending = null;
        state.last_rejection = rejection;
        state.status = .awaiting_source;
        if (session.remaining(state) == 0) return session.exhaust(id, revision, state);
        return session.save(id, revision, state);
    }

    fn exhaust(session: Session, id: []const u8, revision: u64, initial: State) HarnessError!Progress {
        var state = initial;
        state.status = .exhausted;
        state.pending = null;
        state.wakeInput = null;
        return session.save(id, revision, state);
    }

    fn remaining(session: Session, state: State) u64 {
        if (state.frame >= state.max_frames) return 0;
        const now = session.clock.now(session.clock.context, session.io);
        if (now < 0 or now >= state.deadline) return 0;
        return @intCast(state.deadline - now);
    }

    fn load(session: Session, id: []const u8) HarnessError!?Snapshot {
        var raw = (try session.store.load(session.allocator, session.io, id)) orelse return null;
        defer raw.deinit(session.allocator);
        if (raw.bytes.len > 4 * 1024 * 1024) return error.InvalidState;
        const document = std.json.parseFromSlice(State, session.allocator, raw.bytes, .{ .allocate = .alloc_always }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidState,
        };
        errdefer document.deinit();
        try session.validate(document.value);
        return .{ .revision = raw.revision, .document = document };
    }

    fn save(session: Session, id: []const u8, expected: ?u64, state: State) HarnessError!Progress {
        try session.validate(state);
        const bytes = try std.json.Stringify.valueAlloc(session.allocator, state, .{});
        defer session.allocator.free(bytes);
        if (bytes.len > 4 * 1024 * 1024) return error.ResourceLimit;
        const revision = try session.store.commit(session.allocator, session.io, id, expected, bytes);
        return .{ .revision = revision, .status = state.status, .frame = state.frame };
    }

    fn validate(session: Session, state: State) HarnessError!void {
        const parked_source = state.status == .parked and state.pending != null and
            state.wait != null and state.wait.?.code == .approval;
        if (state.version != 1 or !validText(state.task, 64 * 1024) or
            state.deadline < 0 or state.max_frames == 0 or state.frame > state.max_frames or
            ((state.status == .source_admitted or parked_source) != (state.pending != null)) or
            ((state.status == .parked) != (state.wait != null)) or
            (state.status != .completed and state.output != .null))
            return error.InvalidState;
        if (state.pending) |source| {
            if (state.frame >= state.max_frames) return error.InvalidState;
            try source.verify(session.allocator, session.digest);
        }
        if (state.last_rejection) |rejection| {
            if (!validText(rejection.message, 64 * 1024)) return error.InvalidState;
        }
        if (state.wait) |value| {
            if (value.message.len != 0 and !validText(value.message, 64 * 1024)) return error.InvalidState;
        }
        if (state.wakeInput) |input| {
            if (state.status != .awaiting_source and state.status != .source_admitted) return error.InvalidState;
            const bytes = canonical.serialize(session.allocator, input.value) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.InvalidState,
            };
            defer session.allocator.free(bytes);
            if (bytes.len > max_wake_bytes) return error.ResourceLimit;
        }
        if (state.status == .completed) {
            const bytes = canonical.serialize(session.allocator, state.output) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.InvalidState,
            };
            defer session.allocator.free(bytes);
            if (bytes.len > 1024 * 1024) return error.ResourceLimit;
        }
    }

    fn storageId(session: Session, id: []const u8) HarnessError![72]u8 {
        if (!validText(id, 4096)) return error.InvalidRun;
        const digest = session.digest.digest(id) catch return error.InvalidRun;
        return "harness:".* ++ digest;
    }
};

fn validText(text: []const u8, max_bytes: usize) bool {
    return text.len != 0 and text.len <= max_bytes and std.unicode.utf8ValidateSlice(text) and std.mem.findScalar(u8, text, 0) == null;
}

test "a persisted Zig cell replays its exact tool prefix after an interrupted evaluation" {
    const Fixture = struct {
        authors: usize = 0,
        sandboxes: usize = 0,
        tools: usize = 0,

        fn self(context: ?*anyopaque) *@This() {
            return @ptrCast(@alignCast(context.?));
        }

        fn now(_: ?*anyopaque, _: std.Io) i64 {
            return 100;
        }

        fn propose(context: ?*anyopaque, _: Allocator, _: std.Io, input: Request) HarnessError!Proposal {
            self(context).authors += 1;
            if (input.tools.len != 1) return error.InvalidRun;
            return .{ .source_reply = if (input.frame == 0)
                "\x60\x60\x60zig\npub fn main() void { }\n\x60\x60\x60"
            else
                "\x60\x60\x60zig\npub fn main() void { _ = 2; }\n\x60\x60\x60" };
        }

        fn grant(_: ?*anyopaque, _: std.Io, input: chain.Authorization) chain.AuthorizeError!void {
            if (!std.mem.eql(u8, input.name, "observe")) return error.Denied;
        }

        fn tool(context: ?*anyopaque, _: Allocator, _: std.Io, data: Json, _: chain.catalog.CallSlot) runner.ScriptFailure!chain.catalog.Result {
            self(context).tools += 1;
            return .{ .value = data };
        }

        fn sandbox(context: *const anyopaque, allocator: Allocator, io: std.Io, script: runner.Script, handler: runner.Handler) runner.ScriptFailure!runner.OwnedOutcome {
            const fixture: *@This() = @ptrCast(@alignCast(@constCast(context)));
            fixture.sandboxes += 1;
            const owned = try allocator.create(std.heap.ArenaAllocator);
            owned.* = .init(allocator);
            errdefer {
                owned.deinit();
                allocator.destroy(owned);
            }
            if (std.mem.find(u8, script.text, "_ = 2") != null) {
                return .{ .arena = owned, .value = .{ .done = .{ .integer = 17 } } };
            }
            const answer = try handler.call_fn(handler.context, owned.allocator(), io, .{ .name = "observe", .payload = .{ .integer = 1 }, .ordinal = 0 });
            if (answer != .integer or answer.integer != 1) return error.InvalidOutcome;
            if (fixture.sandboxes == 1) return error.Canceled;
            return .{ .arena = owned, .value = .{ .park = .{ .code = .event, .message = "Waiting for fixture evidence" } } };
        }
    };

    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const files: engine_store.FileStore = .{ .directory = tmp.dir, .digest = .standard };
    var fixture: Fixture = .{};
    var catalog = try chain.catalog.Catalog.make(allocator, .standard, &.{.{
        .name = "observe",
        .description = "Reads test evidence",
        .capabilities = &.{"memory:read:fixture"},
        .context = &fixture,
        .invoke = Fixture.tool,
    }});
    defer catalog.deinit();
    const service: chain.Chain = .{
        .interpreter = .{ .context = &fixture, .run_fn = Fixture.sandbox },
        .store = files.service(),
        .catalog = &catalog,
        .authorize = .{ .context = null, .check = Fixture.grant },
        .digest = .standard,
    };
    const session: Session = .{
        .allocator = allocator,
        .io = io,
        .digest = .standard,
        .store = files.service(),
        .author = .{ .context = &fixture, .propose = Fixture.propose },
        .evaluator = .durableChain(&service),
        .catalog = &catalog,
        .clock = .{ .context = null, .now = Fixture.now },
    };
    _ = try session.start("test-run", "Inspect the fixture.", .{});
    try std.testing.expectError(error.Canceled, session.advance("test-run"));
    var interrupted = (try session.inspect("test-run")).?;
    defer interrupted.deinit();
    try std.testing.expectEqual(Status.source_admitted, interrupted.state().status);
    const parked = try session.advance("test-run");
    try std.testing.expectEqual(Status.parked, parked.status);
    try std.testing.expectEqual(@as(usize, 1), fixture.authors);
    try std.testing.expectEqual(@as(usize, 1), fixture.tools);
    try std.testing.expectError(error.InvalidWake, session.wake("test-run", parked.revision, .approval));
    try std.testing.expectError(error.RevisionConflict, session.wake("test-run", interrupted.revision, .event));
    _ = try session.wake("test-run", parked.revision, .event);
    const completed = try session.advance("test-run");
    try std.testing.expectEqual(Status.completed, completed.status);
    try std.testing.expectEqual(@as(u32, 2), completed.frame);
    var result = (try session.inspect("test-run")).?;
    defer result.deinit();
    try std.testing.expectEqual(@as(i64, 17), result.state().output.integer);
    try std.testing.expectEqual(@as(usize, 2), fixture.authors);
    try std.testing.expectEqual(@as(usize, 3), fixture.sandboxes);
}
