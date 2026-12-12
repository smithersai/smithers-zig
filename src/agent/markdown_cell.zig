//! Runs an approved Markdown action through the durable native Zig cell harness.
const std = @import("std");
const action = @import("markdown_action.zig");
const capability = @import("../capability.zig");
const crypto = @import("../crypto.zig");
const deferred = @import("../durable_deferred.zig");
const engine = @import("../engine.zig");
const storage = @import("../engine_store.zig");
const chain = @import("../codemode/chain.zig");
const runner = @import("../codemode/runner.zig");
const cell = @import("../harness/session.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;

pub const Seat = struct {
    name: []const u8,
    model: []const u8,
    /// Host identity covering provider setup, implementation, and model policy.
    execution_digest: [64]u8,
    author: cell.Author,
    chain: chain.Chain,
    scope: ?Scope = null,

    pub const Scope = struct { context: ?*anyopaque, close: *const fn (?*anyopaque, Io) void };
};

pub const Seats = struct {
    context: ?*anyopaque,
    resolve: *const fn (?*anyopaque, Allocator, Io, action.Request) engine.RuntimeError!Seat,
};

pub const Wake = struct {
    context: ?*anyopaque,
    /// Revalidates the exact parked cell and host evidence before it may advance.
    authorize: *const fn (?*anyopaque, Allocator, Io, action.Request, u64, cell.ParkCode) engine.RuntimeError!bool,
};

pub const Executor = struct {
    store: storage.Store,
    clock: cell.Clock,
    digest: crypto.Digest,
    seats: Seats,
    wake: ?Wake = null,
    limits: cell.Limits = .{},

    pub fn service(executor: *Executor) action.Executor {
        return .{ .context = executor, .run = run };
    }

    fn run(context: ?*anyopaque, output: Allocator, io: Io, request: action.Request) engine.RuntimeError!engine.ActionOutcome {
        const executor: *const Executor = @ptrCast(@alignCast(context orelse return error.ActionDispatchFailed));
        try io.checkCancel();
        if (executor.limits.max_frames == 0 or executor.limits.max_frames > 1024 or executor.limits.total_ms == 0 or
            executor.limits.total_ms > std.math.maxInt(i64)) return error.ActionDispatchFailed;
        const tool_authority = try request.toolAuthority();
        var owned: std.heap.ArenaAllocator = .init(output);
        defer owned.deinit();
        const arena = owned.allocator();
        const selected = try executor.seats.resolve(executor.seats.context, arena, io, request);
        defer if (selected.scope) |scope| scope.close(scope.context, io);
        if (!contains(request.seats, selected.name) or !valid(selected.model)) return error.ActionDispatchFailed;
        _ = crypto.parseDigest(&selected.execution_digest) catch return error.ActionDispatchFailed;
        const catalog = selected.chain.catalog;
        if (catalog.entries.len > 1024) return error.ActionDispatchFailed;
        for (catalog.entries) |entry| {
            const declared = entry.capabilities orelse return error.CapabilityOutsideGrant;
            if (declared.len > 256) return error.CapabilityOutsideGrant;
            for (declared) |pattern| try require(tool_authority, pattern);
        }

        const input = try std.json.Stringify.valueAlloc(arena, .{ request.execution_id, request.step.text() }, .{});
        const digest = try executor.digest.digest(input);
        const identity = "markdown-cell/".* ++ digest;
        const binding = "markdown-seat/".* ++ digest;
        try executor.bind(arena, io, &binding, selected, request);
        var scope: LinkScope = .{
            .deadline = request.lease_until_ms,
            .clock = executor.clock,
            .chain = selected.chain,
            .authority = tool_authority,
            .policy = selected.chain.authorize,
            .seat_author = selected.author,
        };
        scope.chain.authorize = .{ .context = &scope, .check = LinkScope.authorize };
        const session: cell.Session = .{
            .allocator = arena,
            .io = io,
            .digest = executor.digest,
            .store = executor.store,
            .author = .{ .context = &scope, .propose = LinkScope.propose },
            .evaluator = .{ .context = &scope, .run = LinkScope.evaluate },
            .catalog = catalog,
            .clock = executor.clock,
        };
        if (session.inspect(&identity) catch |err| return handle(err)) |snapshot| {
            var current = snapshot;
            defer current.deinit();
            if (!std.mem.eql(u8, current.state().task, request.prompt)) return error.ExecutionIdentityConflict;
            if (current.state().status == .parked and request.resume_value != null) {
                const wait = current.state().wait orelse return error.ActionDispatchFailed;
                const wakes = executor.wake orelse return park(output, request, current.revision, wait.code);
                if (!try wakes.authorize(wakes.context, arena, io, request, current.revision, wait.code))
                    return park(output, request, current.revision, wait.code);
                const wake_input: ?cell.WakeInput = switch (wait.code) {
                    .event, .approval => .{ .value = request.resume_value.? },
                    else => null,
                };
                _ = session.wakeWithInput(&identity, current.revision, wait.code, wake_input) catch |err| return handle(err);
            }
        } else {
            _ = session.start(&identity, request.prompt, executor.limits) catch |err| return handle(err);
        }
        for (0..executor.limits.max_frames + 1) |_| {
            if (scope.expired(io)) return error.RevisionConflict;
            var frame: std.heap.ArenaAllocator = .init(output);
            defer frame.deinit();
            var turn = session;
            turn.allocator = frame.allocator();
            const progress = turn.advance(&identity) catch |err| return handle(err);
            switch (progress.status) {
                .awaiting_source, .source_admitted => continue,
                .completed, .exhausted, .parked => break,
            }
        }
        var state = (session.inspect(&identity) catch |err| return handle(err)) orelse return error.ActionDispatchFailed;
        defer state.deinit();
        const settled = state.state();
        return switch (settled.status) {
            .completed => .{ .success = try document(output, settled.output) },
            .parked => park(output, request, state.revision, (settled.wait orelse return error.ActionDispatchFailed).code),
            .exhausted => .{ .failure = try document(output, .{ ._tag = "HarnessExhausted", .code = "harness_exhausted" }) },
            else => error.RevisionConflict,
        };
    }

    fn bind(executor: *const Executor, arena: Allocator, io: Io, id: []const u8, seat: Seat, request: action.Request) engine.RuntimeError!void {
        const Tool = struct {
            name: []const u8,
            digest: []const u8,
            description: []const u8,
            schema: ?[]const u8,
            capabilities: ?[]const []const u8,
        };
        const tools = try arena.alloc(Tool, seat.chain.catalog.entries.len);
        for (seat.chain.catalog.entries, tools) |entry, *tool| {
            tool.* = .{
                .name = entry.name,
                .digest = entry.digest orelse return error.ActionDispatchFailed,
                .description = entry.description,
                .schema = entry.input_schema_json,
                .capabilities = entry.capabilities,
            };
        }
        const prompt = try executor.digest.digest(request.prompt);
        const declared = try std.json.Stringify.valueAlloc(arena, .{
            .version = @as(u8, 1),
            .prompt = &prompt,
            .seat = seat.name,
            .model = seat.model,
            .execution = &seat.execution_digest,
            .authority = request.authority.groups,
            .tools = tools,
            .limits = executor.limits,
        }, .{});
        const fingerprint = try executor.digest.digest(declared);
        if (try executor.store.load(arena, io, id)) |prior| {
            var existing = prior;
            defer existing.deinit(arena);
            if (!std.mem.eql(u8, existing.bytes, &fingerprint)) return error.ExecutionIdentityConflict;
            return;
        }
        _ = executor.store.commit(arena, io, id, null, &fingerprint) catch |err| switch (err) {
            error.RevisionConflict => {
                var existing = (try executor.store.load(arena, io, id)) orelse return error.RevisionConflict;
                defer existing.deinit(arena);
                if (!std.mem.eql(u8, existing.bytes, &fingerprint)) return error.ExecutionIdentityConflict;
                return;
            },
            else => return err,
        };
    }
};

const LinkScope = struct {
    deadline: i64,
    clock: cell.Clock,
    chain: chain.Chain,
    authority: *const capability.CapabilitySet,
    policy: chain.Authorize,
    seat_author: cell.Author,

    fn expired(scope: *const LinkScope, io: Io) bool {
        const now = scope.clock.now(scope.clock.context, io);
        return now < 0 or now >= scope.deadline;
    }

    fn propose(context: ?*anyopaque, arena: Allocator, io: Io, input: cell.Request) cell.HarnessError!cell.Proposal {
        const scope: *const LinkScope = @ptrCast(@alignCast(context orelse return error.AuthorUnavailable));
        try io.checkCancel();
        const now = scope.clock.now(scope.clock.context, io);
        if (now < 0 or now >= scope.deadline) return error.RevisionConflict;
        var request = input;
        request.remaining_ms = @min(input.remaining_ms, @as(u64, @intCast(scope.deadline - now)));
        return scope.seat_author.propose(scope.seat_author.context, arena, io, request);
    }

    fn authorize(context: ?*anyopaque, io: Io, request: chain.Authorization) chain.AuthorizeError!void {
        const scope: *const LinkScope = @ptrCast(@alignCast(context orelse return error.AuthorizeUnavailable));
        if (scope.expired(io)) return error.AuthorizeUnavailable;
        for (request.capabilities) |pattern| require(scope.authority, pattern) catch return error.Denied;
        return scope.policy.check(scope.policy.context, io, request);
    }

    fn evaluate(context: *const anyopaque, allocator: Allocator, io: Io, id: []const u8, frame: u32, script: runner.Script) runner.ScriptFailure!runner.OwnedOutcome {
        const scope: *const LinkScope = @ptrCast(@alignCast(context));
        try io.checkCancel();
        if (scope.expired(io)) return error.AuthorizeUnavailable;
        return scope.chain.runLink(allocator, io, id, frame, script);
    }
};

fn park(output: Allocator, request: action.Request, revision: u64, code: cell.ParkCode) engine.RuntimeError!engine.ActionOutcome {
    const reason = @tagName(code);
    return .{ .park = .{
        .reason = reason,
        .token = try waitToken(output, request.flow, request.execution_id, revision, code),
        .request = try std.fmt.allocPrint(output, "cell-{s}", .{reason}),
    } };
}

pub fn waitToken(output: Allocator, flow: []const u8, execution: []const u8, revision: u64, code: cell.ParkCode) engine.RuntimeError![]u8 {
    const reason = @tagName(code);
    const name = try std.fmt.allocPrint(output, "WaitFor/cell-{s}#{d}", .{ reason, revision });
    defer output.free(name);
    const address: deferred.Address = .{ .flow_name = flow, .execution_id = execution, .deferred_name = name };
    return address.encode(output) catch |err| return handle(err);
}

fn document(allocator: Allocator, value: anytype) engine.RuntimeError!std.json.Value {
    const bytes = try std.json.Stringify.valueAlloc(allocator, value, .{});
    defer allocator.free(bytes);
    return std.json.parseFromSliceLeaky(std.json.Value, allocator, bytes, .{ .allocate = .alloc_always }) catch |err| return handle(err);
}

fn contains(names: []const []const u8, selected: []const u8) bool {
    if (!valid(selected)) return false;
    for (names) |name| if (std.mem.eql(u8, name, selected)) return true;
    return false;
}

fn valid(value: []const u8) bool {
    return value.len != 0 and value.len <= 4096 and std.mem.indexOfScalar(u8, value, 0) == null and std.unicode.utf8ValidateSlice(value);
}

fn require(authority: *const capability.CapabilitySet, source: []const u8) error{CapabilityOutsideGrant}!void {
    const pattern = capability.parsePattern(source) catch return error.CapabilityOutsideGrant;
    if (!authority.allowsPattern(pattern)) return error.CapabilityOutsideGrant;
}

fn handle(err: anyerror) engine.RuntimeError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        error.StoreUnavailable => error.StoreUnavailable,
        error.IntegrityMismatch, error.ReplayDivergence => error.IntegrityMismatch,
        error.CommitUncertain, error.CallUncertain => error.CommitUncertain,
        error.RevisionConflict, error.AuthorizeUnavailable => error.RevisionConflict,
        else => error.ActionDispatchFailed,
    };
}
