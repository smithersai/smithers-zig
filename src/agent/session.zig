//! Binds an approved flow and seat to one revision-fenced durable agent run.
const std = @import("std");
const artifact = @import("../artifacts/store.zig");
const canonical = @import("../canonical.zig");
const capability = @import("../capability.zig");
const catalog = @import("../codemode/catalog.zig");
const runner = @import("../codemode/runner.zig");
const crypto = @import("../crypto.zig");
const harness = @import("../harness/session.zig");
const registry = @import("../registry.zig");
const historical = @import("../registry/historical_source.zig");
const restore = @import("../registry/execution_snapshot_restore.zig");
const runs = @import("../run_store.zig");
const storage = @import("../engine_store.zig");
const frontmatter = @import("../core/skill.zig");
const markdown_source = @import("markdown_source.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;
const Ceiling = capability.CapabilitySet;
const max_claims = 256;
pub const AgentSessionError = harness.HarnessError || markdown_source.Error || runs.RunStoreError || error{
    EnvelopeMismatch,
    InvalidLaunch,
    LaunchFailed,
    SeatUnresolved,
    SandboxRefused,
    FenceLost,
    Busy,
    EvidenceRequired,
    Quarantined,
};

pub const Launch = struct {
    run_id: []const u8,
    plan_id: []const u8,
    flow: []const u8,
    execution_digest: [64]u8,
    seat: []const u8,
    payload: Json,
    limits: harness.Limits,
};

pub const Acceptance = enum { accepted, pending };
pub const Claim = struct { owner: runs.OwnerId, evidence: ?runs.ownership.LivenessEvidence = null };

pub const Renderer = struct {
    context: ?*anyopaque,
    render: *const fn (?*anyopaque, Allocator, Io, registry.Descriptor, []const u8, Json) AgentSessionError![]const u8,

    pub const markdown: Renderer = .{ .context = null, .render = renderMarkdown };

    fn renderMarkdown(_: ?*anyopaque, allocator: Allocator, _: Io, descriptor: registry.Descriptor, body: []const u8, payload: Json) AgentSessionError![]const u8 {
        const schema = registry.descriptor.field(descriptor.value, "input") orelse return error.InvalidDescriptor;
        const tag = try registry.descriptor.requiredString(schema, "_tag");
        if (!equal(tag, "MarkdownArgs") or descriptor.body_kind != .Markdown) return error.InvalidDescriptor;
        if (payload != .object) return error.InvalidLaunch;
        const args = payload.object.get("args") orelse return error.InvalidLaunch;
        if (args != .string) return error.InvalidLaunch;
        const resource = registry.descriptor.field(descriptor.value, "body") orelse return error.InvalidDescriptor;
        const directory = try registry.descriptor.requiredString(resource, "baseDirectory");
        return registry.markdown.render(allocator, body, directory, args.string) catch |err| switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.InvalidPrompt => error.LaunchFailed,
        };
    }
};

pub const Seat = struct {
    model_id: []const u8,
    context_window_tokens: u32,
    author: harness.Author,
    evaluator: harness.Evaluator,
    tools: *const catalog.Catalog,
    release: ?Release = null,

    pub const Release = struct { context: ?*anyopaque, close: *const fn (?*anyopaque, Io) void };

    fn close(seat: Seat, io: Io) void {
        if (seat.release) |release| release.close(release.context, io);
    }
};

pub const SeatResolver = struct {
    context: ?*anyopaque,
    /// The host resolves the seat and acquires a scoped, authorized tool catalog.
    resolve: *const fn (?*anyopaque, Allocator, Io, []const u8, []const u8, registry.Descriptor) AgentSessionError!Seat,

    pub const service_id = "@smthrs/agent/SeatResolver";
};

pub const MarkdownIdentity = struct {
    run_id: []const u8,
    plan_id: []const u8,
    flow: []const u8,
    execution: [64]u8,
    launch: [64]u8,
};

pub const PrivateArchive = struct {
    context: ?*anyopaque,
    /// Certify a private manifest already bound to this exact live admission.
    /// The callback may return null when there is no retained source and must
    /// return the same receipt when that admission is retried.
    bind: *const fn (?*anyopaque, Allocator, Io, MarkdownIdentity, registry.Descriptor, []const u8) AgentSessionError!?artifact.Digest,
    /// Reauthorizes this run's exact receipt and returns its borrowed scope.
    open: *const fn (?*anyopaque, Allocator, Io, MarkdownIdentity, artifact.Digest) historical.Error!?restore.Restorer,
};

pub const ScopedSeat = struct { seat: Seat, model_resource: []const u8 };
pub const ScopedSeatRequest = struct {
    identity: MarkdownIdentity,
    name: []const u8,
    descriptor: registry.Descriptor,
    host_authority: *const Ceiling,
    tool_authority: *const Ceiling,
};

pub const ScopedSeatResolver = struct {
    context: ?*anyopaque,
    /// Bind the model and evaluator to these authorities. Provider calls and
    /// executable tools still need current grants when invoked.
    resolve: *const fn (?*anyopaque, Allocator, Io, ScopedSeatRequest) AgentSessionError!ScopedSeat,
};

pub const MarkdownPolicy = struct {
    context: ?*anyopaque,
    /// Return owned, current authority for this exact approved run.
    authority: *const fn (?*anyopaque, Allocator, Io, MarkdownIdentity) AgentSessionError!Ceiling,
    seats: ScopedSeatResolver,
    archive: ?PrivateArchive = null,
};

const MarkdownRecord = struct {
    prompt_digest: [64]u8,
    authority: []const Ceiling.Group,
    model_resource: []const u8,
    receipt: ?[64]u8 = null,
};

const Record = struct {
    version: u8 = 1,
    plan_id: []const u8,
    flowId: []const u8,
    execution_digest: [64]u8,
    launch_digest: [64]u8,
    seat: []const u8,
    model: []const u8,
    context_window_tokens: u32,
    tools_digest: [64]u8,
    task: []const u8,
    limits: harness.Limits,
    cell_revision: u64 = 0,
    cell: ?harness.State = null,
    markdown: ?MarkdownRecord = null,

    pub fn jsonStringify(record: Record, writer: *std.json.Stringify) Io.Writer.Error!void {
        try writer.beginObject();
        inline for (@typeInfo(Record).@"struct".field_names) |field| {
            if (comptime std.mem.eql(u8, field, "markdown")) {
                if (record.markdown) |evidence| {
                    try writer.objectField(field);
                    try writer.write(evidence);
                }
            } else {
                try writer.objectField(field);
                try writer.write(@field(record, field));
            }
        }
        try writer.endObject();
    }
};

pub const Progress = struct {
    status: runs.RunStatus,
    revision: u64,
    frame: u32,
    wait: ?harness.ParkCode = null,
};

pub const AgentSession = struct {
    run_store: runs.RunStore,
    registry: *registry.Registry,
    renderer: Renderer,
    seats: SeatResolver,
    markdown: ?MarkdownPolicy = null,

    /// Admits the same approved launch idempotently, including after a restart.
    pub fn launch(agent: AgentSession, request: Launch) AgentSessionError!Acceptance {
        const store = agent.run_store;
        if (!validText(request.run_id, 4096) or !validText(request.plan_id, 4096) or
            !validText(request.flow, 4096) or !validText(request.seat, 4096) or
            request.limits.max_frames == 0 or request.limits.total_ms == 0 or request.limits.total_ms > std.math.maxInt(i64))
            return error.InvalidLaunch;
        _ = crypto.parseDigest(&request.execution_digest) catch return error.InvalidLaunch;
        const approval = try launchDigest(store.allocator, store.digest, request);
        if (try agent.knownLaunch(request.run_id, approval)) return .accepted;

        var view = try agent.registry.view();
        defer view.deinit();
        const descriptor = (view.get(request.flow) catch |err| switch (err) {
            error.NotFound => return .pending,
            else => return err,
        }).*;
        if (descriptor.body_kind != .Markdown) return .pending;
        if (agent.markdown) |policy| return agent.launchMarkdown(policy, request, approval);
        var body = try agent.registry.loadBody(store.allocator, descriptor, request.execution_digest);
        defer body.deinit(store.allocator);
        var arena: std.heap.ArenaAllocator = .init(store.allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        const seat = try agent.resolve(scratch, request.run_id, request.seat, descriptor);
        defer seat.close(store.io);
        const task = try agent.renderer.render(agent.renderer.context, scratch, store.io, descriptor, body.bytes, request.payload);
        return agent.createLaunch(scratch, request, approval, seat, task, null);
    }

    fn launchMarkdown(agent: AgentSession, policy: MarkdownPolicy, request: Launch, digest: [64]u8) AgentSessionError!Acceptance {
        const store = agent.run_store;
        var arena: std.heap.ArenaAllocator = .init(store.allocator);
        defer arena.deinit();
        const allocator = arena.allocator();
        const id: MarkdownIdentity = .{ .run_id = request.run_id, .plan_id = request.plan_id, .flow = request.flow, .execution = request.execution_digest, .launch = digest };
        var authority = try policy.authority(policy.context, allocator, store.io, id);
        defer authority.deinit();
        try validateAuthority(authority.groups);
        const reader: markdown_source.Reader = .{ .sources = .{ .registry = agent.registry }, .digest = store.digest };
        var selected = try reader.load(allocator, store.io, .{ .flow = id.flow, .execution = id.execution, .phase = .current_admission, .authority = &authority });
        defer selected.deinit();
        const scoped = try scopedSeat(policy.seats, allocator, store.io, id, request.seat, &selected);
        defer scoped.seat.close(store.io);
        const task = try agent.renderer.render(agent.renderer.context, allocator, store.io, selected.descriptor().*, selected.bytes(), request.payload);
        if (!validText(task, markdown_source.max_prompt_bytes)) return error.LaunchFailed;
        const prompt = store.digest.digest(frontmatter.splitFrontmatter(selected.bytes()).body) catch return error.DigestFailed;
        const receipt = if (policy.archive) |archive| try archive.bind(archive.context, allocator, store.io, id, selected.descriptor().*, selected.bytes()) else null;
        return agent.createLaunch(allocator, request, digest, scoped.seat, task, .{
            .prompt_digest = prompt,
            .authority = authority.groups,
            .model_resource = scoped.model_resource,
            .receipt = if (receipt) |manifest| manifest.text() else null,
        });
    }

    fn createLaunch(agent: AgentSession, scratch: Allocator, request: Launch, approval: [64]u8, seat: Seat, task: []const u8, proof: ?MarkdownRecord) AgentSessionError!Acceptance {
        const store = agent.run_store;
        if (!validText(task, 64 * 1024)) return error.LaunchFailed;
        const document = try std.json.Stringify.valueAlloc(scratch, Record{
            .version = if (proof == null) 1 else 2,
            .plan_id = request.plan_id,
            .flowId = request.flow,
            .execution_digest = request.execution_digest,
            .launch_digest = approval,
            .seat = request.seat,
            .model = seat.model_id,
            .context_window_tokens = seat.context_window_tokens,
            .tools_digest = try toolsDigest(scratch, store.digest, seat.tools),
            .task = task,
            .limits = request.limits,
            .markdown = proof,
        }, .{});
        store.create(request.run_id, document) catch |err| switch (err) {
            error.Constraint => if (!try agent.knownLaunch(request.run_id, approval)) return error.Busy,
            else => return err,
        };
        return .accepted;
    }

    pub fn inspect(agent: AgentSession, id: []const u8) AgentSessionError!Progress {
        var row = try agent.run_store.get(id);
        defer row.deinit();
        const parsed = try decode(agent.run_store.allocator, row.row().stateJson);
        defer parsed.deinit();
        return progress(row.row().snapshot.status, parsed.value);
    }

    /// The completed output owns its storage and may outlive the agent and registry.
    pub fn result(agent: AgentSession, id: []const u8) AgentSessionError!?std.json.Parsed(Json) {
        const store = agent.run_store;
        var row = try store.get(id);
        defer row.deinit();
        if (row.row().snapshot.status != .completed) return null;
        const parsed = try decode(store.allocator, row.row().stateJson);
        defer parsed.deinit();
        const cell = parsed.value.cell orelse return error.DecodeFailed;
        if (cell.status != .completed) return error.DecodeFailed;
        const bytes = try std.json.Stringify.valueAlloc(store.allocator, cell.output, .{});
        defer store.allocator.free(bytes);
        return std.json.parseFromSlice(Json, store.allocator, bytes, .{ .allocate = .alloc_always }) catch |err| switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            else => error.DecodeFailed,
        };
    }

    pub fn advance(agent: AgentSession, id: []const u8, claim: Claim) AgentSessionError!Progress {
        return agent.drive(id, claim, null);
    }

    pub fn wake(agent: AgentSession, id: []const u8, claim: Claim, revision: u64, code: harness.ParkCode) AgentSessionError!Progress {
        return agent.drive(id, claim, .{ .revision = revision, .code = code });
    }

    fn drive(agent: AgentSession, id: []const u8, claim: Claim, wake_request: ?Wake) AgentSessionError!Progress {
        const store = agent.run_store;
        var row = try store.get(id);
        defer row.deinit();
        const parsed = try decode(store.allocator, row.row().stateJson);
        defer parsed.deinit();
        const recorded = parsed.value;
        const initial = row.row().snapshot;
        const current = progress(initial.status, recorded);
        if (row.row().rewindAuditId != null) return error.Quarantined;
        if (runs.terminal(initial.status)) {
            if (wake_request != null) return error.InvalidWake;
            return current;
        }
        if (wake_request) |request| {
            if (recorded.cell_revision != request.revision) return error.RevisionConflict;
            if (current.wait != request.code or (initial.status != .suspended and !owned(row.row().*, claim.owner))) return error.InvalidWake;
        } else if (current.wait != null and row.row().cancelRequestedAtMs == null) {
            return current;
        }
        if (row.row().cancelRequestedAtMs != null) {
            try agent.claimRun(row.row().*, claim);
            return switch (try store.transitionOwned(id, claim.owner, .cancelled, null, .cancel_present)) {
                .transitioned => progress(.cancelled, recorded),
                .guard_failed, .fence_lost, .not_found => error.FenceLost,
            };
        }

        var arena: std.heap.ArenaAllocator = .init(store.allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        var scoped: ?*PreparedMarkdown = null;
        defer if (scoped) |prepared| {
            prepared.source.deinit();
            scratch.destroy(prepared);
        };
        var live: ?registry.View = null;
        defer if (live) |*view| view.deinit();
        const seat = if (recorded.markdown) |evidence| blk: {
            const policy = agent.markdown orelse return error.EnvelopeMismatch;
            scoped = try agent.reopenMarkdown(scratch, id, recorded, evidence, policy);
            break :blk scoped.?.seat;
        } else blk: {
            live = try agent.registry.view();
            const descriptor = (try live.?.get(recorded.flowId)).*;
            var body = try agent.registry.loadBody(store.allocator, descriptor, recorded.execution_digest);
            body.deinit(store.allocator);
            break :blk try agent.resolve(scratch, id, recorded.seat, descriptor);
        };
        defer seat.close(store.io);
        const tools = try toolsDigest(scratch, store.digest, seat.tools);
        if (!equal(seat.model_id, recorded.model) or seat.context_window_tokens != recorded.context_window_tokens or
            !equal(&tools, &recorded.tools_digest)) return error.EnvelopeMismatch;

        if (scoped != null) {
            var fresh = try store.get(id);
            defer fresh.deinit();
            if (fresh.row().cancelRequestedAtMs != null) return error.Canceled;
            if (fresh.row().rewindAuditId != null or fresh.row().controlPaused) return error.Quarantined;
            if (fresh.revision != row.revision) return error.FenceLost;
            try agent.claimRun(fresh.row().*, claim);
        } else try agent.claimRun(row.row().*, claim);
        const address = "harness:".* ++ (store.digest.digest(id) catch return error.InvalidLaunch);
        var operation: Operation = .{
            .store = store,
            .id = id,
            .owner = claim.owner,
            .address = address,
            .opened_at = row.row().createdAtMs,
            .author = seat.author,
            .evaluator = seat.evaluator,
        };
        var native: harness.Session = .{
            .allocator = store.allocator,
            .io = store.io,
            .digest = store.digest,
            .store = .{ .context = &operation, .vtable = &.{ .load = Operation.load, .commit = Operation.commit } },
            .author = .{ .context = &operation, .propose = Operation.propose },
            .evaluator = .{ .context = &operation, .run = Operation.evaluate },
            .catalog = seat.tools,
            .clock = .{ .context = &operation, .now = Operation.admissionClock },
        };
        if (recorded.cell == null) _ = try native.start(id, recorded.task, recorded.limits);
        native.clock = .{ .context = store.clock.context, .now = store.clock.now_ms };
        if (wake_request) |request| {
            _ = try native.wake(id, request.revision, request.code);
        } else {
            _ = try native.advance(id);
        }
        return agent.inspect(id);
    }

    fn reopenMarkdown(agent: AgentSession, allocator: Allocator, run_id: []const u8, recorded: Record, evidence: MarkdownRecord, policy: MarkdownPolicy) AgentSessionError!*PreparedMarkdown {
        const store = agent.run_store;
        const id: MarkdownIdentity = .{ .run_id = run_id, .plan_id = recorded.plan_id, .flow = recorded.flowId, .execution = recorded.execution_digest, .launch = recorded.launch_digest };
        var current = try policy.authority(policy.context, allocator, store.io, id);
        defer current.deinit();
        try validateAuthority(current.groups);
        try validateAuthority(evidence.authority);
        var admitted = current.attenuate(allocator, evidence.authority) catch |err| return authorityError(err);
        defer admitted.deinit();
        const receipt = if (evidence.receipt) |text| artifact.Digest.parse(&text) catch return error.EnvelopeMismatch else null;
        var archive: ?ArchiveLookup = if (receipt) |manifest|
            if (policy.archive) |service| .{ .identity = id, .manifest = manifest, .service = service } else null
        else
            null;
        const reader: markdown_source.Reader = .{
            .sources = .{ .registry = agent.registry, .archive = if (archive) |*lookup| .{ .context = lookup, .authorize = ArchiveLookup.authorize } else null },
            .digest = store.digest,
        };
        const prepared = try allocator.create(PreparedMarkdown);
        errdefer allocator.destroy(prepared);
        prepared.source = try reader.load(allocator, store.io, .{ .flow = id.flow, .execution = id.execution, .prompt = evidence.prompt_digest, .phase = .approved_execution, .authority = &admitted });
        errdefer prepared.source.deinit();
        if (prepared.source.source.closure()) |closure| {
            const manifest = receipt orelse return error.ExecutionChanged;
            if (!closure.manifest.eql(manifest)) return error.ExecutionChanged;
        }
        const scoped = try scopedSeat(policy.seats, allocator, store.io, id, recorded.seat, &prepared.source);
        errdefer scoped.seat.close(store.io);
        if (!equal(scoped.model_resource, evidence.model_resource)) return error.EnvelopeMismatch;
        prepared.seat = scoped.seat;
        return prepared;
    }

    fn claimRun(agent: AgentSession, row: runs.RunRow, claim: Claim) AgentSessionError!void {
        if (owned(row, claim.owner)) return;
        const store = agent.run_store;
        const now = store.clock.now_ms(store.clock.context, store.io);
        switch (try store.claimAndOwn(row.runId, row.snapshot, claim.owner, now, claim.evidence)) {
            .activated => {},
            .quarantined => return error.Quarantined,
            .evidence_required => return error.EvidenceRequired,
            .not_found => return error.NotFoundRow,
            else => return error.Busy,
        }
    }

    fn resolve(agent: AgentSession, allocator: Allocator, id: []const u8, seat_name: []const u8, descriptor: registry.Descriptor) AgentSessionError!Seat {
        const io = agent.run_store.io;
        const seat = try agent.seats.resolve(agent.seats.context, allocator, io, id, seat_name, descriptor);
        errdefer seat.close(io);
        if (!validText(seat.model_id, 4096) or seat.context_window_tokens == 0) return error.SeatUnresolved;
        return seat;
    }

    fn knownLaunch(agent: AgentSession, id: []const u8, approval: [64]u8) AgentSessionError!bool {
        var row = agent.run_store.get(id) catch |err| switch (err) {
            error.NotFoundRow => return false,
            else => return err,
        };
        defer row.deinit();
        const parsed = try decode(agent.run_store.allocator, row.row().stateJson);
        defer parsed.deinit();
        if (!equal(&parsed.value.launch_digest, &approval)) return error.EnvelopeMismatch;
        return true;
    }
};

const PreparedMarkdown = struct { source: markdown_source.Selection, seat: Seat };

const ArchiveLookup = struct {
    identity: MarkdownIdentity,
    manifest: artifact.Digest,
    service: PrivateArchive,

    fn authorize(context: ?*anyopaque, allocator: Allocator, io: Io, name: []const u8, expected: [64]u8) historical.Error!?restore.Restorer {
        const lookup: *const ArchiveLookup = @ptrCast(@alignCast(context orelse return null));
        if (!equal(name, lookup.identity.flow) or !equal(&expected, &lookup.identity.execution)) return null;
        const service = lookup.service;
        return service.open(service.context, allocator, io, lookup.identity, lookup.manifest);
    }
};

fn scopedSeat(service: ScopedSeatResolver, allocator: Allocator, io: Io, id: MarkdownIdentity, name: []const u8, selected: *const markdown_source.Selection) AgentSessionError!ScopedSeat {
    const tools = selected.executableAuthority();
    const scoped = try service.resolve(service.context, allocator, io, .{
        .identity = id,
        .name = name,
        .descriptor = selected.descriptor().*,
        .host_authority = &selected.host,
        .tool_authority = tools,
    });
    errdefer scoped.seat.close(io);
    if (!validText(scoped.seat.model_id, 4096) or scoped.seat.context_window_tokens == 0) return error.SeatUnresolved;
    try selected.requireHostModel(scoped.model_resource);
    if (scoped.seat.tools.entries.len > 1024) return error.CapabilityOutsideGrant;
    for (scoped.seat.tools.entries) |entry| {
        const declarations = entry.capabilities orelse return error.CapabilityOutsideGrant;
        if (declarations.len > max_claims) return error.CapabilityOutsideGrant;
        for (declarations) |declaration| {
            const pattern = capability.parsePattern(declaration) catch return error.CapabilityOutsideGrant;
            if (!tools.allowsPattern(pattern)) return error.CapabilityOutsideGrant;
        }
    }
    return scoped;
}

fn validateAuthority(groups: []const Ceiling.Group) AgentSessionError!void {
    var remaining: usize = max_claims;
    if (groups.len > remaining) return error.CapabilityOutsideGrant;
    for (groups) |group| {
        if (group.len > remaining) return error.CapabilityOutsideGrant;
        remaining -= group.len;
    }
}

fn authorityError(err: Ceiling.Error) AgentSessionError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.CapabilityOutsideGrant,
    };
}

const Wake = struct { revision: u64, code: harness.ParkCode };

fn progress(status: runs.RunStatus, record: Record) Progress {
    return .{
        .status = status,
        .revision = record.cell_revision,
        .frame = if (record.cell) |cell| cell.frame else 0,
        .wait = activeWait(status, record.cell),
    };
}

fn activeWait(status: runs.RunStatus, state: ?harness.State) ?harness.ParkCode {
    if (runs.terminal(status)) return null;
    const cell = state orelse return null;
    const wait = cell.wait orelse return null;
    return wait.code;
}

const Operation = struct {
    store: runs.RunStore,
    id: []const u8,
    owner: runs.OwnerId,
    address: [72]u8,
    opened_at: i64,
    author: harness.Author,
    evaluator: harness.Evaluator,

    fn propose(context: ?*anyopaque, allocator: Allocator, io: Io, input: harness.Request) harness.HarnessError!harness.Proposal {
        const operation: *const Operation = @ptrCast(@alignCast(context orelse return error.AuthorUnavailable));
        try operation.checkFence();
        return operation.author.propose(operation.author.context, allocator, io, input);
    }

    fn evaluate(context: *const anyopaque, allocator: Allocator, io: Io, id: []const u8, frame: u32, source: runner.Script) runner.ScriptFailure!runner.OwnedOutcome {
        const operation: *const Operation = @ptrCast(@alignCast(context));
        operation.checkFence() catch |err| return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.Canceled, error.RevisionConflict => error.Canceled,
            else => error.RunnerUnavailable,
        };
        return operation.evaluator.run(operation.evaluator.context, allocator, io, id, frame, source);
    }

    fn checkFence(operation: *const Operation) storage.StoreError!void {
        var row = operation.store.get(operation.id) catch |err| return storageError(err);
        defer row.deinit();
        if (!owned(row.row().*, operation.owner) or row.row().rewindAuditId != null or row.row().cancelRequestedAtMs != null) return error.RevisionConflict;
    }

    fn admissionClock(context: ?*anyopaque, _: Io) i64 {
        const operation: *const Operation = @ptrCast(@alignCast(context orelse return -1));
        return operation.opened_at;
    }

    fn load(context: *const anyopaque, allocator: Allocator, io: Io, address: []const u8) storage.StoreError!?storage.Snapshot {
        const operation: *const Operation = @ptrCast(@alignCast(context));
        if (!equal(address, &operation.address)) return error.InvalidExecutionId;
        var store = operation.store;
        store.allocator = allocator;
        store.io = io;
        var row = store.get(operation.id) catch |err| return storageError(err);
        defer row.deinit();
        if (!owned(row.row().*, operation.owner) or row.row().rewindAuditId != null or row.row().cancelRequestedAtMs != null) return error.RevisionConflict;
        const decoded = decode(allocator, row.row().stateJson) catch |err| return storageError(err);
        defer decoded.deinit();
        const state = decoded.value.cell orelse return null;
        const bytes = try std.json.Stringify.valueAlloc(allocator, state, .{});
        return .{ .storage = bytes, .bytes = bytes, .revision = decoded.value.cell_revision };
    }

    fn commit(context: *const anyopaque, allocator: Allocator, io: Io, address: []const u8, expected: ?u64, bytes: []const u8) storage.StoreError!u64 {
        const operation: *const Operation = @ptrCast(@alignCast(context));
        if (!equal(address, &operation.address)) return error.InvalidExecutionId;
        var store = operation.store;
        store.allocator = allocator;
        store.io = io;
        var row = store.get(operation.id) catch |err| return storageError(err);
        defer row.deinit();
        if (!owned(row.row().*, operation.owner) or row.row().rewindAuditId != null or row.row().cancelRequestedAtMs != null) return error.RevisionConflict;
        const decoded = decode(allocator, row.row().stateJson) catch |err| return storageError(err);
        defer decoded.deinit();
        var record = decoded.value;
        const old_revision = if (record.cell != null) record.cell_revision else null;
        if (old_revision != expected) return error.RevisionConflict;
        const state = std.json.parseFromSlice(harness.State, allocator, bytes, .{ .allocate = .alloc_always }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.IntegrityMismatch,
        };
        defer state.deinit();
        if (!equal(record.task, state.value.task) or record.limits.max_frames != state.value.max_frames) return error.IntegrityMismatch;
        record.cell_revision = std.math.add(u64, record.cell_revision, 1) catch return error.RevisionOverflow;
        record.cell = state.value;
        const status: runs.RunStatus = switch (state.value.status) {
            .awaiting_source, .source_admitted => .running,
            .parked => .suspended,
            .completed => .completed,
            .exhausted => .failed,
        };
        const waiting: ?runs.Waiting = if (state.value.wait) |wait| .{ .reason = @tagName(wait.code) } else null;
        const encoded = try std.json.Stringify.valueAlloc(allocator, record, .{});
        defer allocator.free(encoded);
        return switch (store.commitOwnedState(operation.id, operation.owner, row.revision, status, encoded, waiting) catch |err| return storageError(err)) {
            .written => record.cell_revision,
            else => error.RevisionConflict,
        };
    }
};

fn decode(allocator: Allocator, bytes: []const u8) AgentSessionError!std.json.Parsed(Record) {
    const document = std.json.parseFromSlice(Record, allocator, bytes, .{ .allocate = .alloc_always }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.DecodeFailed,
    };
    errdefer document.deinit();
    const record = document.value;
    const version: u8 = if (record.markdown == null) 1 else 2;
    if (record.version != version or ((record.cell_revision == 0) != (record.cell == null))) return error.DecodeFailed;
    return document;
}

fn launchDigest(allocator: Allocator, digest: crypto.Digest, request: Launch) AgentSessionError![64]u8 {
    const payload = canonical.serialize(allocator, request.payload) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidLaunch,
    };
    defer allocator.free(payload);
    if (payload.len > 1024 * 1024) return error.InvalidLaunch;
    const material = try std.json.Stringify.valueAlloc(allocator, .{
        "agent-launch-v1", request.run_id,            request.plan_id,         request.flow, request.execution_digest,
        request.seat,      request.limits.max_frames, request.limits.total_ms, payload,
    }, .{});
    defer allocator.free(material);
    return digest.digest(material) catch error.InvalidLaunch;
}

fn toolsDigest(allocator: Allocator, digest: crypto.Digest, tools: *const catalog.Catalog) AgentSessionError![64]u8 {
    const Tool = struct { name: []const u8, declaration: []const u8, description: []const u8, claims: ?[]const []const u8 };
    const admissions = try allocator.alloc(Tool, tools.entries.len);
    defer allocator.free(admissions);
    for (tools.entries, admissions) |entry, *admission| {
        admission.* = .{
            .name = entry.name,
            .declaration = entry.digest orelse return error.SeatUnresolved,
            .description = entry.description,
            .claims = entry.capabilities,
        };
    }
    const bytes = try std.json.Stringify.valueAlloc(allocator, admissions, .{});
    defer allocator.free(bytes);
    return digest.digest(bytes) catch error.SeatUnresolved;
}

fn owned(row: runs.RunRow, owner: runs.OwnerId) bool {
    const current = row.snapshot.owner orelse return false;
    return row.snapshot.status == .running and row.claim == null and current.pid == owner.pid and
        equal(current.host_id, owner.host_id) and equal(current.nonce, owner.nonce);
}

fn storageError(err: AgentSessionError) storage.StoreError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        error.CommitUncertain => error.CommitUncertain,
        error.DecodeFailed => error.IntegrityMismatch,
        error.NotFoundRow => error.RevisionConflict,
        else => error.StoreUnavailable,
    };
}

fn validText(text: []const u8, limit: usize) bool {
    return text.len != 0 and text.len <= limit and std.unicode.utf8ValidateSlice(text) and std.mem.findScalar(u8, text, 0) == null;
}

fn equal(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}

test {
    _ = @import("session_source_conformance.zig");
}
