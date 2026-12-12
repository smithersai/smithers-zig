//! Durable prefix replay for one authored code-mode link.
const std = @import("std");
const canonical = @import("../canonical.zig");
const crypto = @import("../crypto.zig");
const storage = @import("../engine_store.zig");
const runner = @import("runner.zig");
const chain_commit = @import("chain_commit.zig");
pub const steering = @import("chain_steering.zig");

pub const catalog = @import("catalog.zig");
pub const author = @import("author.zig");
pub const lineage = @import("chain_lineage.zig");
pub const events = @import("chain_events.zig");
pub const journal_projection = @import("chain_journal_projection.zig");
pub const outbox = @import("chain_outbox.zig");
pub const ChainError = error{ ReplayDivergence, InvalidJournal, CallUncertain };

pub const AuthorizeError = error{ Denied, ApprovalRequired, AuthorizeUnavailable };
pub const Authorization = struct {
    name: []const u8,
    capabilities: []const []const u8,
    slot: catalog.CallSlot,
};

pub const Authorize = struct {
    context: ?*anyopaque,
    check: *const fn (?*anyopaque, std.Io, Authorization) AuthorizeError!void,
};

pub const LinkBudget = struct {
    per_link: ?u32 = null,
    remaining_total: ?u64 = null,
};

/// Counts the committed prefix seen this pass, including replayed slots.
/// Only the adapter's admission failures populate fuel.
pub const LinkProgress = struct {
    calls: u32 = 0,
    replayed: u32 = 0,
    fuel: ?enum { link, total } = null,
};

pub const Chain = struct {
    interpreter: runner.Runner,
    store: storage.Store,
    catalog: *const catalog.Catalog,
    authorize: Authorize,
    digest: crypto.Digest,
    event_commit: ?chain_commit.Port = null,
    steering_port: ?steering.Port = null,

    pub fn commitState(chain: *const Chain, arena: std.mem.Allocator, io: std.Io, scope: []const u8, key: []const u8, expected: ?u64, bytes: []const u8, batch: chain_commit.Batch) storage.StoreError!u64 {
        if (chain.event_commit) |port| {
            if (!port.binds(chain.store, scope)) return error.IntegrityMismatch;
            return port.commit(port.context, arena, io, key, expected, bytes, batch);
        }
        return chain.store.commit(arena, io, key, expected, bytes);
    }

    /// Replays settled calls and checks that the script consumed their entire prefix.
    /// The store must be dedicated to this chain service and use atomic CAS.
    pub fn runLink(
        chain: *const Chain,
        allocator: std.mem.Allocator,
        io: std.Io,
        id: []const u8,
        link: u32,
        script: runner.Script,
    ) runner.ScriptFailure!runner.OwnedOutcome {
        var progress: LinkProgress = .{};
        return chain.runLinkMeasured(allocator, io, id, link, script, .{}, &progress);
    }

    pub fn runLinkMeasured(
        chain: *const Chain,
        allocator: std.mem.Allocator,
        io: std.Io,
        id: []const u8,
        link: u32,
        script: runner.Script,
        budget: LinkBudget,
        progress: *LinkProgress,
    ) runner.ScriptFailure!runner.OwnedOutcome {
        progress.* = .{};
        if (chain.event_commit) |port| if (!port.binds(chain.store, id)) return error.InvalidJournal;
        const expected = try runner.Script.make(chain.digest, script.text);
        if (!same(&script.digest, &expected.digest)) return error.ReplayDivergence;
        var session: Link = .{ .chain = chain, .id = id, .link = link, .script = &expected.digest, .budget = budget, .progress = progress };
        var outcome = try chain.interpreter.run(allocator, io, script, .{ .context = &session, .call_fn = dispatch });
        errdefer outcome.deinit();
        const final = try session.slotId(allocator, progress.calls);
        if (chain.store.load(allocator, io, &final) catch |err| return storeError(err)) |snapshot| {
            var existing = snapshot;
            existing.deinit(allocator);
            return error.ReplayDivergence;
        }
        return outcome;
    }
};

const Record = struct {
    version: u8 = 1,
    key: catalog.CallKey,
    name: []const u8,
    payloadDigest: []const u8,
    settled: bool = false,
    value: std.json.Value = .null,
};

const Link = struct {
    chain: *const Chain,
    id: []const u8,
    link: u32,
    script: []const u8,
    budget: LinkBudget,
    progress: *LinkProgress,

    fn slotId(run: Link, allocator: std.mem.Allocator, ordinal: u32) runner.ScriptFailure![69]u8 {
        // A position owns one record even when the script, tool declaration or payload changes.
        const material = try std.json.Stringify.valueAlloc(allocator, .{ run.id, run.link, ordinal }, .{});
        defer allocator.free(material);
        const digest = run.chain.digest.digest(material) catch return error.InvalidJournal;
        return "call/".* ++ digest;
    }
};

fn dispatch(
    context: ?*anyopaque,
    arena: std.mem.Allocator,
    io: std.Io,
    request: runner.Request,
) runner.ScriptFailure!std.json.Value {
    const run: *Link = @ptrCast(@alignCast(context orelse return error.InvalidJournal));
    if (run.progress.calls != request.ordinal or request.ordinal == std.math.maxInt(u32)) return error.ReplayDivergence;
    const id = try run.slotId(arena, request.ordinal);
    var prior = run.chain.store.load(arena, io, &id) catch |err| return storeError(err);
    defer if (prior) |*snapshot| snapshot.deinit(arena);
    if (prior == null) {
        if (run.budget.per_link) |limit| if (request.ordinal >= limit) {
            run.progress.fuel = .link;
            return error.ResourceLimit;
        };
        if (run.budget.remaining_total) |limit| if (request.ordinal >= limit) {
            run.progress.fuel = .total;
            return error.ResourceLimit;
        };
    }
    const entry = run.chain.catalog.lookup(request.name) orelse return if (prior != null) error.ReplayDivergence else error.ToolDenied;
    const payload = try encode(arena, request.payload);
    defer arena.free(payload);
    const digest = run.chain.digest.digest(payload) catch return error.InvalidJournal;
    var record: Record = .{
        .key = .{ .link = run.link, .scriptDigest = run.script, .ordinal = request.ordinal, .entryDigest = entry.digest.? },
        .name = entry.name,
        .payloadDigest = &digest,
    };
    if (prior) |existing| {
        const value = try replay(arena, existing.bytes, record);
        run.progress.calls += 1;
        run.progress.replayed += 1;
        return value;
    }
    const slot: catalog.CallSlot = .{ .chain = run.id, .key = record.key };
    run.chain.authorize.check(run.chain.authorize.context, io, .{
        .name = entry.name,
        .capabilities = entry.capabilities orelse &.{"*"},
        .slot = slot,
    }) catch |err| switch (err) {
        error.Denied => {
            record.value = try observation(arena, "permission_denied", .{ .message = "The host denied this call" });
            record.settled = true;
            _ = try commit(run, arena, io, &id, null, record, .{});
            run.progress.calls += 1;
            return record.value;
        },
        else => |other| return other,
    };
    const event_payload = if (run.chain.event_commit != null)
        std.json.parseFromSliceLeaky(std.json.Value, arena, payload, .{ .allocate = .alloc_always }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidFrame,
        }
    else
        request.payload;
    const author_steering = if (std.mem.eql(u8, entry.name, author.declaration.name)) run.chain.steering_port else null;
    const effective_payload = if (author_steering) |boundary|
        try boundary.prepare(boundary.context, arena, io, .{
            .slot = slot,
            .payload = event_payload,
            .payload_digest = &digest,
        })
    else
        request.payload;
    const revision = try commit(run, arena, io, &id, null, record, .{ .reserve_event = true });
    if (author_steering) |boundary| try boundary.verify(boundary.context, arena, io, run.id);
    const invoked = try entry.invoke(entry.context, arena, io, effective_payload, slot);
    record.value = switch (invoked) {
        .value => |value| value,
        .failure => |failure| try observation(arena, "call_failed", failure),
    };
    record.settled = true;
    const event: events.Event = .{
        .chain = if (run.id.len == 0) null else run.id,
        .data = .{ .CallSettled = .{
            .link = record.key.link,
            .key = .{
                .link = record.key.link,
                .scriptDigest = record.key.scriptDigest,
                .ordinal = record.key.ordinal,
                .entryDigest = record.key.entryDigest,
            },
            .name = record.name,
            .payload = event_payload,
            .result = record.value,
        } },
    };
    _ = try commit(run, arena, io, &id, revision, record, .{ .events = if (invoked == .value) &.{event} else &.{} });
    run.progress.calls += 1;
    return record.value;
}

fn encode(allocator: std.mem.Allocator, value: std.json.Value) runner.ScriptFailure![]u8 {
    return canonical.serialize(allocator, value) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidFrame,
    };
}

fn commit(
    run: *const Link,
    allocator: std.mem.Allocator,
    io: std.Io,
    id: []const u8,
    expected: ?u64,
    record: Record,
    batch: chain_commit.Batch,
) runner.ScriptFailure!u64 {
    const verified = try encode(allocator, record.value);
    defer allocator.free(verified);
    const bytes = try std.json.Stringify.valueAlloc(allocator, record, .{});
    defer allocator.free(bytes);
    return run.chain.commitState(allocator, io, run.id, id, expected, bytes, batch) catch |err| return storeError(err);
}

fn replay(allocator: std.mem.Allocator, bytes: []const u8, proposed: Record) runner.ScriptFailure!std.json.Value {
    const saved = std.json.parseFromSliceLeaky(Record, allocator, bytes, .{ .allocate = .alloc_always }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidJournal,
    };
    if (saved.version != 1) return error.InvalidJournal;
    if (proposed.key.link != saved.key.link or proposed.key.ordinal != saved.key.ordinal) return error.InvalidJournal;
    if (!same(proposed.key.entryDigest, saved.key.entryDigest) or !same(proposed.key.scriptDigest, saved.key.scriptDigest) or
        !same(proposed.name, saved.name) or !same(proposed.payloadDigest, saved.payloadDigest)) return error.ReplayDivergence;
    if (!saved.settled) return error.CallUncertain;
    return saved.value;
}

fn observation(arena: std.mem.Allocator, tag: []const u8, failure: catalog.CallError) runner.ScriptFailure!std.json.Value {
    var fields: std.json.ObjectMap = .{};
    errdefer fields.deinit(arena);
    try fields.put(arena, "_tag", .{ .string = "Observation" });
    try fields.put(arena, "code", .{ .string = tag });
    try fields.put(arena, "message", .{ .string = failure.message });
    if (failure.cause) |code| try fields.put(arena, "cause", .{ .string = code });
    return .{ .object = fields };
}

fn storeError(err: storage.StoreError) runner.ScriptFailure {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        error.CommitUncertain, error.RevisionConflict => error.CallUncertain,
        else => error.InvalidJournal,
    };
}

fn same(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}

test {
    _ = author.testing;
    _ = lineage.testing;
    _ = journal_projection.testing;
    _ = outbox.testing;
}

test "chain replays a settled host call once and reevaluates an unjournaled approval" {
    const Harness = struct {
        calls: u32 = 0,
        approvals: u32 = 0,
        approve: bool = false,

        fn authorize(context: ?*anyopaque, _: std.Io, request: Authorization) AuthorizeError!void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            self.approvals += 1;
            if (!same(request.name, "echo") or request.capabilities.len != 0) return error.Denied;
            if (!self.approve) return error.ApprovalRequired;
        }

        fn tool(
            context: ?*anyopaque,
            _: std.mem.Allocator,
            _: std.Io,
            value: std.json.Value,
            _: catalog.CallSlot,
        ) runner.ScriptFailure!catalog.Result {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            self.calls += 1;
            return .{ .value = value };
        }

        fn interpret(
            _: *const anyopaque,
            allocator: std.mem.Allocator,
            io: std.Io,
            script: runner.Script,
            handler: runner.Handler,
        ) runner.ScriptFailure!runner.OwnedOutcome {
            var input: std.Io.Reader = .fixed(if (same(script.text, "test"))
                "{\"call\":{\"name\":\"echo\",\"payload\":1}}\n{\"outcome\":{\"_tag\":\"Done\",\"value\":1}}\n"
            else
                "{\"call\":{\"name\":\"echo\",\"payload\":2}}\n{\"outcome\":{\"_tag\":\"Done\",\"value\":2}}\n");
            var bytes: [32]u8 = undefined;
            var output: std.Io.Writer = .fixed(&bytes);
            return runner.exchange(allocator, io, .standard, &input, &output, handler, 1);
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const store: storage.FileStore = .{ .directory = tmp.dir, .digest = .standard };
    var harness: Harness = .{};
    var tools = try catalog.Catalog.make(allocator, .standard, &.{.{
        .name = "echo",
        .description = "Return a value",
        .capabilities = &.{},
        .context = &harness,
        .invoke = Harness.tool,
    }});
    defer tools.deinit();
    const chain: Chain = .{
        .interpreter = .{ .context = &harness, .run_fn = Harness.interpret },
        .store = store.service(),
        .catalog = &tools,
        .authorize = .{ .context = &harness, .check = Harness.authorize },
        .digest = .standard,
    };
    const script = try runner.Script.make(.standard, "test");
    try std.testing.expectError(error.ApprovalRequired, chain.runLink(allocator, io, "chain", 0, script));
    harness.approve = true;
    var first = try chain.runLink(allocator, io, "chain", 0, script);
    defer first.deinit();
    var replayed = try chain.runLink(allocator, io, "chain", 0, script);
    defer replayed.deinit();
    try std.testing.expectEqual(@as(i64, 1), replayed.value.done.integer);
    try std.testing.expectEqual(@as(u32, 1), harness.calls);
    try std.testing.expectEqual(@as(u32, 2), harness.approvals);
    const changed = try runner.Script.make(.standard, "changed");
    try std.testing.expectError(error.ReplayDivergence, chain.runLink(allocator, io, "chain", 0, changed));
}
