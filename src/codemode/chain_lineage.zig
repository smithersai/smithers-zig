//! A durable root Chain with transparent native script continuations.
const std = @import("std");
const chain = @import("chain.zig");
const wire = @import("chain_lineage_wire.zig");
const runner = @import("runner.zig");
const author = @import("author.zig");
const storage = @import("../engine_store.zig");
const trampoline = @import("../trampoline.zig");
const json = @import("../rpc/json.zig");
const fields = @import("../journal/action_fact_wire.zig");
const events = @import("chain_events.zig");
const commit_port = @import("chain_commit.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;

pub const Error = runner.ScriptFailure || storage.StoreError || error{
    LineageNotFound,
    LineageConflict,
    AuthorUnavailable,
    AuthorExhausted,
    Denied,
};
pub const Fuel = wire.Fuel;
pub const State = wire.State;
pub const Status = wire.Status;
pub const Counters = wire.Counters;
pub const testing = @import("chain_lineage_conformance.zig");

pub const Options = struct {
    id: []const u8 = "",
    goal: []const u8,
    envelope: Json = .null,
    context: []const []const u8 = &.{},
    fuel: Fuel = .{},
    /// A host can provide an already-admitted first script. Without one the
    /// first link is the authorized harness author call, counted at link zero.
    seed: ?[]const u8 = null,
};

pub const Progress = struct { status: Status, counts: Counters };

pub const Read = struct {
    revision: u64,
    parsed: std.json.Parsed(State),

    pub fn deinit(read: *Read) void {
        read.parsed.deinit();
        read.* = undefined;
    }
};

pub const Runtime = struct {
    driver: *const chain.Chain,
    author_entry: ?*const author.link.Entry = null,

    pub fn start(runtime: Runtime, allocator: Allocator, io: Io, options: Options) Error!Progress {
        try io.checkCancel();
        if (!wire.rootId(options.id)) return error.InvalidJournal;
        _ = try options.fuel.tree();
        try wire.validateContext(options.goal, options.context);
        if (options.context.len >= author.max_context_lines) return error.ResourceLimit;
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        const seed: ?wire.Program = if (options.seed) |text| try wire.Program.make(scratch, runtime.driver.digest, text) else null;
        const envelope = try wire.canonicalValue(scratch, options.envelope);
        const admission = try std.json.Stringify.valueAlloc(scratch, .{
            .goal = options.goal,
            .context = options.context,
            .fuel = options.fuel,
            .envelope = envelope,
            .seed = seed,
        }, .{});
        const hash = runtime.driver.digest.digest(admission) catch return error.InvalidJournal;
        const state: State = .{
            .id = options.id,
            .admission = &hash,
            .goal = options.goal,
            .context = options.context,
            .fuel = options.fuel,
            .authored = seed,
        };
        var captured: EventBatch = .{};
        try captured.add(state.id, .{ .ChainStarted = .{ .goal = options.goal, .envelope = options.envelope } });
        if (seed) |program| try captured.add(state.id, .{ .LinkAuthored = .{ .link = 0, .script = eventScript(program) } });
        runtime.persist(scratch, io, null, state, captured.items()) catch |err| switch (err) {
            error.LineageConflict => {
                var existing = try runtime.poll(allocator, io, options.id);
                defer existing.deinit();
                if (!wire.same(existing.parsed.value.admission, &hash)) return error.ReplayDivergence;
                return progress(existing.parsed.value);
            },
            else => return err,
        };
        return progress(state);
    }

    pub fn poll(runtime: Runtime, allocator: Allocator, io: Io, id: []const u8) Error!Read {
        const key = try runtime.headKey(id);
        var blob = (try runtime.driver.store.load(allocator, io, &key)) orelse return error.LineageNotFound;
        defer blob.deinit(allocator);
        return .{ .revision = blob.revision, .parsed = try wire.decode(allocator, blob.bytes, id, runtime.driver.digest) };
    }

    /// One durable transition at most. The head publishes the successor and
    /// the preceding end together. Call slots use the exact same scope and
    /// link on replay, including after an acknowledgement is lost.
    pub fn advance(runtime: Runtime, allocator: Allocator, io: Io, id: []const u8) Error!Progress {
        var read = try runtime.poll(allocator, io, id);
        defer read.deinit();
        const state = &read.parsed.value;
        if (state.status == .done or state.status == .parked) return progress(state.*);
        const was_waiting = state.status == .approval_wait;
        const previous_open = state.open_calls;
        const previous_link = state.link;
        const scratch = read.parsed.arena.allocator();
        const total = try state.fuel.tree();
        var captured: EventBatch = .{};

        if (state.link >= state.fuel.links) {
            const message = try std.fmt.allocPrint(scratch, "the chain reached its budget of {d} links", .{state.fuel.links});
            park(state, .{ .code = .quota, .message = message });
        } else if (state.authored) |program| {
            try runtime.runScript(allocator, scratch, io, state, program, total, &captured);
        } else {
            try runtime.bootstrap(scratch, io, state, total, &captured);
        }

        if (state.link != previous_link) {
            const successor = eventScript(state.authored orelse return error.InvalidJournal);
            try captured.add(state.id, .{ .LinkAuthored = .{ .link = state.link, .script = successor } });
            try captured.add(state.id, .{ .LinkEnded = .{ .link = previous_link, .outcome = .{ .To = successor } } });
        } else switch (state.status) {
            .done => try captured.add(state.id, .{ .LinkEnded = .{ .link = previous_link, .outcome = .{ .Done = state.result } } }),
            .parked => {
                const reason = state.reason orelse return error.InvalidJournal;
                try captured.add(state.id, .{ .LinkEnded = .{ .link = previous_link, .outcome = .{ .Park = .{ .code = reason.code, .message = reason.message } } } });
            },
            else => {},
        }
        if (!(was_waiting and state.status == .approval_wait and state.open_calls == previous_open))
            try runtime.persist(scratch, io, read.revision, state.*, captured.items());
        return progress(state.*);
    }

    /// Advance a bounded number of transitions, returning promptly at the
    /// first terminal outcome or unsettled approval.
    pub fn drive(runtime: Runtime, allocator: Allocator, io: Io, id: []const u8, transitions: u32) Error!Progress {
        if (transitions == 0) {
            var state = try runtime.poll(allocator, io, id);
            defer state.deinit();
            return progress(state.parsed.value);
        }
        var result = try runtime.advance(allocator, io, id);
        for (1..transitions) |_| {
            if (result.status != .active) break;
            result = try runtime.advance(allocator, io, id);
        }
        return result;
    }

    fn runScript(runtime: Runtime, allocator: Allocator, arena: Allocator, io: Io, state: *State, program: wire.Program, total: u64, captured: *EventBatch) Error!void {
        var measured: chain.LinkProgress = .{};
        var outcome = runtime.driver.runLinkMeasured(allocator, io, state.id, state.link, try program.script(runtime.driver.digest), .{
            .per_link = state.fuel.per_link,
            .remaining_total = total - state.closed_calls,
        }, &measured) catch |err| {
            if (err != error.ApprovalRequired and !(err == error.ResourceLimit and measured.fuel != null)) return err;
            try checkProgress(state, measured.calls);
            if (err == error.ApprovalRequired) {
                waitApproval(state);
            } else {
                try noFuel(arena, state, total, measured.fuel.? == .link, captured);
            }
            return;
        };
        defer outcome.deinit();
        try checkProgress(state, measured.calls);
        switch (outcome.value) {
            .done => |value| {
                state.result = try copyValue(arena, value);
                finish(state, .done, null);
            },
            .park => |value| park(state, .{ .code = value.code, .message = try arena.dupe(u8, value.message) }),
            .to => |next| {
                // The interpreter supplies the text. Its digest is derived
                // independently before the head can admit the successor.
                const successor = try wire.Program.make(arena, runtime.driver.digest, try arena.dupe(u8, next.text));
                handoff(state, successor);
            },
        }
    }

    fn bootstrap(runtime: Runtime, arena: Allocator, io: Io, state: *State, total: u64, captured: *EventBatch) Error!void {
        const ordinal = state.open_calls;
        if (ordinal >= state.fuel.per_link or ordinal >= total - state.closed_calls)
            return noFuel(arena, state, total, ordinal >= state.fuel.per_link, captured);
        const declaration = author.declaration.digest(runtime.driver.digest) catch return error.InvalidJournal;
        const claim: chain.catalog.CallSlot = .{ .chain = state.id, .key = .{
            .link = state.link,
            .ordinal = ordinal,
            .scriptDigest = "",
            .entryDigest = &declaration,
        } };
        const request = try contextPayload(arena, state.*);
        const key = try runtime.authorKey(arena, claim);
        const bytes = try wire.canonicalValue(arena, request);
        const payload_digest = runtime.driver.digest.digest(bytes) catch return error.InvalidJournal;
        const receipt = (try runtime.loadAuthor(arena, io, &key, claim, &payload_digest)) orelse pending: {
            const entry = runtime.author_entry orelse return error.AuthorUnavailable;
            if (!wire.same(&entry.declaration_digest, &declaration)) return error.ReplayDivergence;
            runtime.driver.authorize.check(runtime.driver.authorize.context, io, .{
                .name = author.declaration.name,
                .capabilities = &.{author.declaration.capability},
                .slot = claim,
            }) catch |err| switch (err) {
                error.ApprovalRequired => {
                    waitApproval(state);
                    return;
                },
                else => |failure| return failure,
            };
            const effective_request = if (runtime.driver.steering_port) |steering|
                try steering.prepare(steering.context, arena, io, .{
                    .slot = claim,
                    .payload = request,
                    .payload_digest = &payload_digest,
                })
            else
                request;
            var writing: AuthorReceipt = .{ .chain = state.id, .key = claim.key, .payload_digest = &payload_digest };
            const revision = try runtime.writeAuthor(arena, io, &key, null, writing, .{ .reserve_event = true });
            if (runtime.driver.steering_port) |steering| try steering.verify(steering.context, arena, io, state.id);
            const selected = try entry.selectAt(arena, io, effective_request, claim);
            var settled: EventBatch = .{};
            switch (selected) {
                .script => |value| {
                    writing.status = .authored;
                    writing.program = try wire.Program.make(arena, runtime.driver.digest, value.text);
                    if (runtime.driver.event_commit != null) {
                        const program = writing.program.?;
                        const result = try fields.record(arena, &.{ .{ "text", fields.text(program.text) }, .{ "digest", fields.text(program.digest) } });
                        try settled.add(state.id, .{ .CallSettled = .{
                            .link = state.link,
                            .key = .{
                                .link = state.link,
                                .ordinal = ordinal,
                                .scriptDigest = "",
                                .entryDigest = &declaration,
                            },
                            .name = author.declaration.name,
                            .payload = request,
                            .result = result,
                        } });
                    }
                },
                .shape => |value| {
                    writing.status = .shape;
                    writing.message = try shapeMessage(arena, value);
                    const prefix = "[shape] ";
                    const message = if (std.mem.startsWith(u8, writing.message, prefix)) writing.message[prefix.len..] else writing.message;
                    try settled.add(state.id, .{ .GateRejected = .{
                        .link = state.link,
                        .ordinal = ordinal,
                        .observation = .{ .kind = .shape, .message = message },
                    } });
                },
                .failure => |failure| {
                    writing.status = if (failure.code == .exhausted) .exhausted else .unavailable;
                    writing.message = "";
                },
            }
            _ = try runtime.writeAuthor(arena, io, &key, revision, writing, .{ .events = settled.items() });
            break :pending writing;
        };
        // Start from the checkpoint ordinal, so a replayed receipt is counted
        // once even when the preceding process lost its head acknowledgement.
        switch (receipt.status) {
            .pending => return error.CallUncertain,
            .unavailable => return error.AuthorUnavailable,
            .exhausted => return error.AuthorExhausted,
            .authored => {
                state.open_calls += 1;
                const program = receipt.program orelse return error.InvalidJournal;
                _ = try program.script(runtime.driver.digest);
                handoff(state, program);
            },
            .shape => {
                state.open_calls += 1;
                try appendShape(arena, state, receipt.message);
                state.status = .active;
                state.reason = null;
            },
        }
    }

    fn headKey(runtime: Runtime, id: []const u8) Error![73]u8 {
        if (!wire.rootId(id)) return error.InvalidJournal;
        const hash = runtime.driver.digest.digest(id) catch return error.InvalidJournal;
        return "chain/v1/".* ++ hash;
    }

    fn authorKey(runtime: Runtime, arena: Allocator, slot: chain.catalog.CallSlot) Error![80]u8 {
        const material = try std.json.Stringify.valueAlloc(arena, .{ slot.chain, slot.key.link, slot.key.ordinal }, .{});
        const hash = runtime.driver.digest.digest(material) catch return error.InvalidJournal;
        return "chain-author/v1/".* ++ hash;
    }

    fn persist(runtime: Runtime, arena: Allocator, io: Io, revision: ?u64, state: State, evidence: []const events.Event) Error!void {
        try state.validate(runtime.driver.digest, state.id);
        const key = try runtime.headKey(state.id);
        const bytes = try std.json.Stringify.valueAlloc(arena, state, .{});
        if (bytes.len > wire.max_checkpoint_bytes) return error.ResourceLimit;
        _ = runtime.driver.commitState(arena, io, state.id, &key, revision, bytes, .{ .events = evidence }) catch |err| switch (err) {
            error.RevisionConflict => return error.LineageConflict,
            else => return err,
        };
    }

    fn writeAuthor(runtime: Runtime, arena: Allocator, io: Io, address: []const u8, revision: ?u64, receipt: AuthorReceipt, batch: commit_port.Batch) Error!u64 {
        const bytes = try std.json.Stringify.valueAlloc(arena, receipt, .{});
        return runtime.driver.commitState(arena, io, receipt.chain, address, revision, bytes, batch) catch |err| switch (err) {
            error.RevisionConflict => error.CallUncertain,
            else => err,
        };
    }

    fn loadAuthor(runtime: Runtime, arena: Allocator, io: Io, address: []const u8, slot: chain.catalog.CallSlot, payload_digest: []const u8) Error!?AuthorReceipt {
        var blob = (try runtime.driver.store.load(arena, io, address)) orelse return null;
        defer blob.deinit(arena);
        json.preflight(arena, blob.bytes, .{ .max_frame = wire.max_checkpoint_bytes, .max_depth = 8, .max_tokens = 128 }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidJournal,
        };
        const receipt = std.json.parseFromSliceLeaky(AuthorReceipt, arena, blob.bytes, .{ .allocate = .alloc_always }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidJournal,
        };
        if (receipt.version != 1 or !wire.same(receipt.chain, slot.chain) or receipt.key.link != slot.key.link or
            receipt.key.ordinal != slot.key.ordinal or receipt.key.scriptDigest.len != 0 or
            !wire.hashText(receipt.key.entryDigest) or !wire.hashText(receipt.payload_digest) or
            (receipt.status == .authored) != (receipt.program != null) or
            (receipt.status == .shape) != (receipt.message.len != 0))
            return error.InvalidJournal;
        if (!wire.same(receipt.key.entryDigest, slot.key.entryDigest) or !wire.same(receipt.payload_digest, payload_digest))
            return error.ReplayDivergence;
        if (!wire.validText(receipt.message, 1024)) return error.InvalidJournal;
        return receipt;
    }
};

const AuthorReceipt = struct {
    version: u8 = 1,
    chain: []const u8,
    key: chain.catalog.CallKey,
    payload_digest: []const u8,
    status: enum { pending, authored, shape, unavailable, exhausted } = .pending,
    program: ?wire.Program = null,
    message: []const u8 = "",
};

fn progress(state: State) Progress {
    return .{ .status = state.status, .counts = state.counters() };
}

fn checkProgress(state: *State, calls: u32) Error!void {
    if (calls < state.open_calls) return error.ReplayDivergence;
    state.open_calls = calls;
}

fn waitApproval(state: *State) void {
    state.status = .approval_wait;
    state.reason = .{ .code = .approval, .message = "the current call requires approval" };
}

fn noFuel(arena: Allocator, state: *State, total: u64, per_link: bool, captured: *EventBatch) Error!void {
    const message = if (per_link)
        try std.fmt.allocPrint(arena, "link {d} exceeded its budget of {d} calls", .{ state.link, state.fuel.per_link })
    else
        try std.fmt.allocPrint(arena, "the chain tree exhausted its budget of {d} calls", .{total});
    try captured.add(state.id, .{ .GateRejected = .{
        .link = state.link,
        .ordinal = state.open_calls,
        .observation = .{ .kind = .fuel, .message = message },
    } });
    park(state, .{ .code = .quota, .message = message });
}

const EventBatch = struct {
    values: [3]events.Event = undefined,
    count: usize = 0,

    fn add(batch: *EventBatch, id: []const u8, data: events.Data) Error!void {
        if (batch.count == batch.values.len) return error.InvalidJournal;
        batch.values[batch.count] = .{ .chain = if (id.len == 0) null else id, .data = data };
        batch.count += 1;
    }

    fn items(batch: *const EventBatch) []const events.Event {
        return batch.values[0..batch.count];
    }
};

fn eventScript(program: wire.Program) events.Script {
    return .{ .text = program.text, .digest = program.digest };
}

fn finish(state: *State, status: Status, reason: ?wire.Reason) void {
    state.closed_calls += state.open_calls;
    state.open_calls = 0;
    state.authored = null;
    state.shape = &.{};
    state.status = status;
    state.reason = reason;
}

fn park(state: *State, reason: wire.Reason) void {
    finish(state, .parked, reason);
}

fn handoff(state: *State, successor: wire.Program) void {
    finish(state, .active, null);
    state.link += 1;
    state.authored = successor;
}

fn appendShape(arena: Allocator, state: *State, message: []const u8) Error!void {
    const marker = "[truncated]";
    if (state.shape.len != 0 and wire.same(state.shape[state.shape.len - 1], marker)) return;
    var remaining: usize = 32_768 - marker.len;
    for (state.shape) |line| {
        if (line.len >= remaining) return error.InvalidJournal;
        remaining -= line.len + 1;
    }
    const next = if (message.len + 1 < remaining and state.shape.len + state.context.len + 2 < author.max_context_lines)
        message
    else
        marker;
    const limit = state.context.len + state.shape.len + 2;
    if (limit > author.max_context_lines) return;
    state.shape = try std.mem.concat(arena, []const u8, &.{ state.shape, &.{next} });
}

fn contextPayload(arena: Allocator, state: State) Error!Json {
    const len = state.context.len + state.shape.len + 1;
    if (len > author.max_context_lines) return error.InvalidJournal;
    var lines = try std.json.Array.initCapacity(arena, len);
    lines.appendAssumeCapacity(fields.text(state.goal));
    for (state.context) |line| lines.appendAssumeCapacity(fields.text(line));
    for (state.shape) |line| lines.appendAssumeCapacity(fields.text(line));
    return fields.record(arena, &.{.{ "context", .{ .array = lines } }});
}

fn shapeMessage(arena: Allocator, value: author.script.Rejection) Allocator.Error![]const u8 {
    return switch (value) {
        .no_block => "[shape] the author output contains no fenced Zig block",
        .multiple_blocks => |count| try std.fmt.allocPrint(arena, "[shape] expected one fenced Zig block, received {d}", .{count}),
        .invalid_text => "[shape] the fenced Zig block is not valid Unicode text",
        .limit_exceeded => "[shape] the authored Zig source exceeds its byte limit",
    };
}

fn copyValue(arena: Allocator, value: Json) Error!Json {
    const encoded = try wire.canonicalValue(arena, value);
    return std.json.parseFromSliceLeaky(Json, arena, encoded, .{ .allocate = .alloc_always }) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidJournal,
    };
}

/// Converts a Chain state to an outer flow result without advancing the
/// outer round for an internal continuation. A script Park is terminal data.
/// Only an unsettled approval makes the outer flow wait on a caller token.
pub fn toTrampoline(arena: Allocator, state: State, approval_token: ?[]const u8) Error!trampoline.Outcome {
    return switch (state.status) {
        .active => .running,
        .approval_wait => .{ .park = .{
            .reason = "approval",
            .token = if (approval_token) |token| try arena.dupe(u8, token) else null,
        } },
        .done => .{ .done = try copyValue(arena, state.result) },
        .parked => parked: {
            const reason = state.reason orelse return error.InvalidJournal;
            break :parked .{ .done = try fields.record(arena, &.{
                .{ "_tag", fields.text("Park") },
                .{ "reason", try fields.record(arena, &.{
                    .{ "code", fields.text(@tagName(reason.code)) },
                    .{ "message", fields.text(try arena.dupe(u8, reason.message)) },
                }) },
            }) };
        },
    };
}
