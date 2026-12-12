//! Installs a single configured Markdown model and native Zig worker on Linux.
const builtin = @import("builtin");
const std = @import("std");
const smithers = @import("smithers");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;
const control = smithers.control;
const run_store = smithers.run_store;
const model = smithers.model;
const sandbox = smithers.linux_sandbox;
const lease_ms = 180_000;
const max_output_tokens = 4096;
const digest: smithers.crypto.Digest = .standard;

pub const Services = struct {
    registry: *smithers.registry.Registry,
    pins: control.resume_run.Pins,
    history: *smithers.journal.SqliteStore,
    read: control.ReadService,
    backend: smithers.engine_store.Store,
    actor: control.protocol.Actor,
    signal_inbox: bool,
    approvals: ?*control.plan_approval.SqliteService,
};

pub const Host = struct {
    allocator: Allocator,
    client: std.http.Client,
    http: smithers.model_host.HttpTransport,
    endpoint: []u8,
    model_id: []const u8,
    seat_name: []const u8,
    model_resource: []u8,
    signed: [1]model.route.Header,
    sensitive: [1]smithers.secrets.binding.Redacted,
    header: []u8,
    sandbox: sandbox.Sandbox,
    catalog: smithers.chain.catalog.Catalog,
    authority: smithers.capability.CapabilitySet,
    one: smithers.agent.markdown_seat.One,
    cells: smithers.agent.markdown_cell.Executor,
    action: smithers.agent.markdown_action.Action,
    pins: control.resume_run.Pins,
    actor: control.protocol.Actor,
    ownership: [64]u8,
    nonce: [32]u8,
    random: std.Random.DefaultPrng,
    admission: control.launch.NativeAdmission,
    launch: control.launch.SqliteService,
    pauses: control.pause_run.SqliteService,
    resumes: control.resume_run.SqliteService,
    worker: control.worker.Worker,
    signals: ?control.signal.SqliteService,
    delivery: control.signal_delivery.Binding,
    node_driver: ?control.markdown_approval.Driver,

    pub fn init(host: *Host, process: std.process.Init, services: Services) !void {
        if (comptime builtin.os.tag != .linux) return error.NativeMarkdownUnavailable;
        const allocator = process.gpa;
        const io = process.io;
        const env = process.environ_map;
        host.allocator = allocator;
        host.model_id = env.get("SMITHERS_MARKDOWN_MODEL") orelse return error.MarkdownModelRequired;
        host.seat_name = env.get("SMITHERS_MARKDOWN_SEAT") orelse return error.MarkdownSeatRequired;
        if (!valid(host.model_id) or !valid(host.seat_name)) return error.InvalidMarkdownModel;
        const address = env.get("SMITHERS_MARKDOWN_MODEL_URL") orelse return error.MarkdownModelEndpointRequired;
        var normalized = try model.endpoint.make(allocator, .{ .url = address }, true);
        defer normalized.deinit();
        host.endpoint = try normalized.render(allocator);
        errdefer allocator.free(host.endpoint);
        host.model_resource = try smithers.agent.markdown_seat.modelResource(allocator, host.endpoint, host.model_id);
        errdefer allocator.free(host.model_resource);
        const token = env.get("SMITHERS_MARKDOWN_MODEL_TOKEN") orelse "";
        if (token.len != 0 and (token.len < 8 or token.len > 4096)) return error.InvalidMarkdownModelCredential;
        host.header = if (token.len == 0) try allocator.alloc(u8, 0) else try std.fmt.allocPrint(allocator, "Bearer {s}", .{token});
        errdefer host.releaseHeader();
        host.signed[0] = .{ .name = "authorization", .value = host.header };
        if (token.len != 0 and !model.route.validHeader(host.signed[0])) return error.InvalidMarkdownModelCredential;
        host.sensitive[0] = .init(token);
        host.client = .{ .allocator = allocator, .io = io };
        errdefer host.client.deinit();
        host.http = .{ .allocator = allocator, .client = &host.client, .allow_loopback_http = true };
        host.sandbox = .{
            .zig_root = env.get("SMITHERS_ZIG_ROOT") orelse return error.RunnerUnavailable,
            .bubblewrap = env.get("SMITHERS_BUBBLEWRAP") orelse return error.RunnerUnavailable,
            .scratch = env.get("SMITHERS_CODEMODE_SCRATCH") orelse return error.RunnerUnavailable,
            .digester = digest,
            .observer = .{ .context = null, .event_fn = sandboxEvent, .failure_fn = sandboxFailure },
        };
        try host.sandbox.preflight(allocator, io);
        host.catalog = try smithers.chain.catalog.Catalog.make(allocator, digest, &.{});
        errdefer host.catalog.deinit();
        const pattern = try smithers.capability.CapabilityPattern.init(.@"model:call", host.model_resource);
        host.authority = try smithers.capability.CapabilitySet.fromPatterns(allocator, &.{pattern});
        errdefer host.authority.deinit();
        try host.compose(io, services, token.len != 0);
    }

    pub fn deinit(host: *Host) void {
        host.authority.deinit();
        host.catalog.deinit();
        host.client.deinit();
        host.releaseHeader();
        host.allocator.free(host.model_resource);
        host.allocator.free(host.endpoint);
        host.* = undefined;
    }

    pub fn mount(host: *Host, rpc: *control.Mount) void {
        rpc.run_admission = host.launch.service();
        rpc.retry_service = host.launch.retryService();
        rpc.pause_service = host.pauses.service();
        rpc.resume_service = host.resumes.service();
        if (host.signals) |*port| rpc.signal_service = port.service();
    }

    pub fn serve(host: *Host, server: *smithers.gateway.http.Server, allocator: Allocator, io: Io) !void {
        const Outcome = union(enum) { gateway: anyerror!void, worker: control.worker.Error!void, signals: control.signal_delivery.Error!void };
        var results: [3]Outcome = undefined;
        var group = Io.Select(Outcome).init(io, &results);
        defer group.cancelDiscard();
        try group.concurrent(.worker, control.worker.Worker.run, .{ host.worker, allocator, io });
        if (host.signals != null) try group.concurrent(.signals, signalLoop, .{ host, allocator, io });
        try group.concurrent(.gateway, smithers.gateway.http.Server.run, .{ server, allocator, io, 8 });
        switch (try group.await()) {
            .gateway => |result| try result,
            .worker => |result| try result,
            .signals => |result| try result,
        }
    }

    fn compose(host: *Host, io: Io, services: Services, has_token: bool) !void {
        const allocator = host.allocator;
        const store = services.read.store;
        const config = try std.json.Stringify.valueAlloc(allocator, .{
            .protocol = "smithers-zig/markdown-seat/v1",
            .endpoint = host.endpoint,
            .model = host.model_id,
            .max_output_tokens = max_output_tokens,
            .seat = host.seat_name,
            .zig_root = host.sandbox.zig_root,
            .bubblewrap = host.sandbox.bubblewrap,
        }, .{});
        defer allocator.free(config);
        host.one = .{
            .name = host.seat_name,
            .model_id = host.model_id,
            .max_output_tokens = max_output_tokens,
            .route = .{
                .id = "markdown-owned-model",
                .provider_name = "openai-compatible",
                .protocol = model.openai_chat.standard.protocol(),
                .endpoint_options = .{ .url = host.endpoint },
                .auth = .{ .context = host, .sign = sign },
                .permission = .{ .context = host, .check = allowModel },
                .transport = host.http.service(),
                .response_start = .fromSeconds(20),
                .retries = .{ .max_retries = 0 },
                .limits = .{ .max_record_bytes = 1024 * 1024, .max_response_bytes = 4 * 1024 * 1024 },
            },
            .execution_digest = try digest.digest(config),
            .outcomes = .{
                .allocator = allocator,
                .io = io,
                .digest = digest,
                .store = services.backend,
                .observer = .{ .context = null, .releaseFailed = modelReceipt },
            },
            .credentials = host.sensitive[0..@intFromBool(has_token)],
            .interpreter = .{
                .interpreter = host.sandbox.runnerService(),
                .store = services.backend,
                .catalog = &host.catalog,
                .authorize = .{ .context = null, .check = denyTool },
                .digest = digest,
            },
            .store = store,
        };
        host.cells = .{
            .store = services.backend,
            .clock = .{ .context = store.clock.context, .now = store.clock.now_ms },
            .digest = digest,
            .seats = host.one.service(),
            .limits = .{ .max_frames = 3, .total_ms = 120_000 },
            .wake = if (services.signal_inbox or services.approvals != null) .{ .context = host, .authorize = cellWake } else null,
        };
        host.action = .{
            .store = store,
            .registry = services.registry,
            .renderer = smithers.agent.Renderer.markdown,
            .executor = host.cells.service(),
        };
        host.pins = services.pins;
        host.actor = services.actor;
        host.ownership = try hostIdentity(allocator, io);
        var entropy: [16]u8 = undefined;
        try io.randomSecure(&entropy);
        host.nonce = std.fmt.bytesToHex(entropy, .lower);
        host.random = .init(std.mem.readInt(u64, entropy[0..8], .little));
        const runtime: smithers.claimed_runtime.ClaimedRuntime = .{
            .run_store = store,
            .actions = host.action.service(),
            .observer = .{ .context = null, .transition = transition },
            .random = host.random.random(),
            .policy = .{ .initial_ms = 1_000, .factor = 2, .max_ms = 4_000, .max_attempts = 2 },
            .lease_ms = lease_ms,
            .authority = &host.authority,
        };
        host.admission = .{ .runtime = runtime };
        host.launch = .{
            .history = services.history,
            .clock = store.clock,
            .digest = digest,
            .redactor = .structural,
            .approval = .{ .context = host, .authorize = approve },
            .admission = host.admission.service(),
        };
        host.pauses = .{ .history = services.history, .store = store, .redactor = .structural };
        host.resumes = .{ .history = services.history, .store = store, .pins = services.pins, .redactor = .structural };
        host.worker = .{
            .catalog = services.read.catalog,
            .driver = .{ .review_store = services.history.writer, .runtime = runtime, .pins = services.pins },
            .claim = .{
                .owner = .{ .host_id = &host.ownership, .pid = processId(), .nonce = &host.nonce },
                .evidence_source = .{ .context = null, .probe = liveness },
            },
            .observer = .{ .context = null, .outcome = workerEvent },
        };
        host.delivery = .{
            .driver = .{
                .writer = services.history.writer,
                .runtime = runtime,
                .waits = .{ .context = host, .check = eventLimit },
            },
            .claim = host.worker.claim,
        };
        host.signals = if (services.signal_inbox) .{
            .store = store,
            .history = services.history,
            .redactor = .structural,
            .delivery = host.delivery.service(),
        } else null;
        host.node_driver = if (services.approvals) |approvals| .{
            .approvals = approvals,
            .targeting = .{ .digest = digest },
            .runtime = runtime,
            .claim = host.worker.claim,
        } else null;
        if (host.node_driver) |*driver| {
            services.approvals.?.node = .{
                .store = store,
                .pins = host.pins,
                .context = &driver.targeting,
                .matches = control.markdown_approval.Targeting.matches,
                .executor = driver.executor(),
            };
            host.worker.approvals = driver.*;
        }
    }

    fn releaseHeader(host: *Host) void {
        std.crypto.secureZero(u8, host.header);
        host.allocator.free(host.header);
    }
};

fn approve(context: ?*anyopaque, arena: Allocator, io: Io, principal: control.protocol.Principal, review: control.launch.Review) control.launch.ApprovalError!void {
    const host: *const Host = @ptrCast(@alignCast(context orelse return error.Unauthorized));
    if (!same(principal.actor.id, host.actor.id) or !same(principal.actor.kind, host.actor.kind)) return error.Unauthorized;
    const recorded = review.execution_digest orelse return error.Unauthorized;
    const actual = host.pins.current(host.pins.context, arena, io, review.flow) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        else => error.PersistenceError,
    };
    if (!same(recorded, actual orelse return error.Unauthorized)) return error.Unauthorized;
    var plan = control.launch.verifiedPlan(arena, digest, review) catch |err| return authorizationError(err);
    defer plan.deinit();
    var authority = control.launch.enforceEnvelope(arena, review.envelope, &host.authority) catch |err| return authorizationError(err);
    defer authority.deinit();
    if (!authority.allows(.{ .action = .@"model:call", .resource = host.model_resource })) return error.Unauthorized;
    for (plan.nodes) |node| {
        for (node.material.capabilities) |claim| {
            const pattern = smithers.capability.parsePattern(claim) catch return error.Unauthorized;
            if (!authority.allowsPattern(pattern)) return error.Unauthorized;
        }
        if (node.material.body != .object) return error.Unauthorized;
        const body = node.material.body.object;
        const name = body.get("action") orelse return error.Unauthorized;
        if (name != .string or !same(name.string, review.flow)) return error.Unauthorized;
        if (!includesSeat(body.get("model") orelse return error.Unauthorized, host.seat_name)) return error.Unauthorized;
    }
}

fn authorizationError(err: control.launch.AdmissionError) control.launch.ApprovalError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        error.PersistenceError => error.PersistenceError,
        error.LaunchFailed, error.Unauthorized => error.Unauthorized,
    };
}

fn includesSeat(value: Json, expected: []const u8) bool {
    if (value == .string) return same(value.string, expected);
    if (value != .array) return false;
    for (value.array.items) |seat| if (seat == .string and same(seat.string, expected)) return true;
    return false;
}

fn sign(context: ?*anyopaque, _: Allocator, io: Io, request: *const model.route.PreparedRequest) model.route.RuntimeError![]const model.route.Header {
    const host: *const Host = @ptrCast(@alignCast(context orelse return error.PermissionDenied));
    try allowModel(context, io, request.modelId, request.url);
    return host.signed[0..@intFromBool(host.header.len != 0)];
}

fn allowModel(context: ?*anyopaque, io: Io, id: []const u8, url: []const u8) model.route.RuntimeError!void {
    const host: *const Host = @ptrCast(@alignCast(context orelse return error.PermissionDenied));
    try io.checkCancel();
    if (!same(id, host.model_id) or !same(url, host.endpoint)) return error.PermissionDenied;
}

fn denyTool(_: ?*anyopaque, _: Io, _: smithers.chain.Authorization) smithers.chain.AuthorizeError!void {
    return error.Denied;
}

fn valid(value: []const u8) bool {
    return value.len != 0 and value.len <= 256 and std.unicode.utf8ValidateSlice(value) and
        std.mem.indexOfAny(u8, value, "\x00\r\n") == null;
}

fn same(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}

fn hostIdentity(allocator: Allocator, io: Io) ![64]u8 {
    const proc = try Io.Dir.openDirAbsolute(io, "/proc", .{ .follow_symlinks = false });
    defer proc.close(io);
    const boot_file = try proc.openFile(io, "sys/kernel/random/boot_id", .{});
    defer boot_file.close(io);
    var file_buffer: [96]u8 = undefined;
    var boot_buffer: [80]u8 = undefined;
    var reader = boot_file.readerStreaming(io, &file_buffer);
    const boot_count = try reader.interface.readSliceShort(&boot_buffer);
    if (boot_count == 0 or boot_count == boot_buffer.len) return error.InvalidNativeHostIdentity;
    var link: [128]u8 = undefined;
    const count = try proc.readLink(io, "self/ns/pid", &link);
    if (count == 0 or count == link.len) return error.InvalidNativeHostIdentity;
    const material = try std.json.Stringify.valueAlloc(allocator, .{ boot_buffer[0..boot_count], link[0..count] }, .{});
    defer allocator.free(material);
    return digest.digest(material);
}

fn processId() u64 {
    if (comptime builtin.os.tag == .linux) return @intCast(std.os.linux.getpid());
    return 0;
}

fn liveness(_: ?*anyopaque, _: Allocator, io: Io, _: []const u8, old: run_store.OwnerId, current: run_store.ownership.LivenessContext) smithers.claimed_runtime.Error!?run_store.ownership.LivenessEvidence {
    if (comptime builtin.os.tag != .linux) return null;
    try io.checkCancel();
    if (!same(old.host_id, current.claimant.host_id) or old.pid == current.claimant.pid) return null;
    const pid = std.math.cast(std.posix.pid_t, old.pid) orelse return null;
    if (pid <= 0) return null;
    std.posix.kill(pid, @fromBackingInt(@intCast(0))) catch |err| switch (err) {
        error.ProcessNotFound => return .{
            .expected_owner = old,
            .checked_at_ms = current.now_ms,
            .kind = .@"same-host-pid-dead",
        },
        else => return null,
    };
    return null;
}

fn sandboxEvent(_: ?*anyopaque, _: [64]u8, _: sandbox.Phase) void {}

fn sandboxFailure(_: ?*anyopaque, _: [64]u8, failure: sandbox.Failure) void {
    std.log.warn("Markdown Zig sandbox {t} {t} {d}ms", .{ failure.phase, failure.reason, failure.elapsed_ms });
}

fn modelReceipt(_: ?*anyopaque, err: smithers.engine_store.StoreError) void {
    std.log.warn("Markdown model receipt {t}", .{err});
}

fn transition(_: ?*anyopaque, id: []const u8, revision: u64, status: smithers.engine.Status, settled: usize) void {
    std.log.info("Markdown run {s} revision={d} status={t} settled={d}", .{ id, revision, status, settled });
}

fn workerEvent(_: ?*anyopaque, event: control.worker.Observer.Event) void {
    switch (event) {
        .scan => |failure| std.log.warn("Markdown run catalog {t}", .{failure}),
        .run => |run| switch (run.result) {
            .observed => {},
            .refused => |failure| if (failure != .ClaimLost) std.log.warn("Markdown run {s} {t}", .{ run.id, failure }),
            .read_failed => |failure| std.log.warn("Markdown run {s} read {t}", .{ run.id, failure }),
        },
    }
}

fn eventLimit(
    context: ?*anyopaque,
    arena: Allocator,
    io: Io,
    row: *const run_store.RunRow,
    input: control.signal.Signal,
) control.signal_delivery.Error!control.signal_delivery.WaitGuard.Admission {
    const host: *const Host = @ptrCast(@alignCast(context orelse return error.SignalDeliveryFailed));
    const launched = row.launch orelse return .pending;
    const review = launched.review orelse return .pending;
    const recorded = review.executionDigest orelse return .pending;
    const wait = row.waiting orelse return .pending;
    if (!same(wait.reason, "event") or !same(wait.request orelse return .pending, "cell-event")) return .pending;
    if (row.controlPaused) return .pending;
    const token = wait.token orelse return .pending;
    var waiting = smithers.durable_deferred.TokenParsed.parse(arena, token) catch |err| return signalFailure(err);
    defer waiting.deinit();
    const address = waiting.address;
    if (!same(address.execution_id, row.runId)) return .refused;
    const pin = host.pins.current(host.pins.context, arena, io, address.flow_name) catch |err| return signalFailure(err);
    if (!same(pin orelse return .pending, recorded)) return .pending;
    const payload = smithers.canonical.serialize(arena, input.payload) catch |err| return signalFailure(err);
    defer arena.free(payload);
    return if (payload.len <= smithers.harness.session.max_wake_bytes) .accepted else .refused;
}

fn signalFailure(err: anyerror) control.signal_delivery.Error {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        else => error.SignalDeliveryFailed,
    };
}

fn cellWake(
    context: ?*anyopaque,
    arena: Allocator,
    io: Io,
    request: smithers.agent.markdown_action.Request,
    revision: u64,
    code: smithers.harness.session.ParkCode,
) smithers.engine.RuntimeError!bool {
    const host: *const Host = @ptrCast(@alignCast(context orelse return error.ActionDispatchFailed));
    const payload = request.resume_value orelse return false;
    if (code != .event and code != .approval) return false;
    const token = try smithers.agent.markdown_cell.waitToken(arena, request.flow, request.execution_id, revision, code);
    if (code == .approval) {
        const driver = host.node_driver orelse return false;
        if (payload != .bool) return false;
        return control.markdown_approval.verifiesDecision(driver.approvals, driver.targeting, arena, io, request.execution_id, token, payload.bool) catch |err| switch (err) {
            error.Canceled => error.Canceled,
            error.OutOfMemory => error.OutOfMemory,
            else => error.ActionDispatchFailed,
        };
    }
    return control.signal_delivery.verifiesDelivery(host.launch.history.writer, arena, io, request.execution_id, token, .{
        .name = "cell-event",
        .payload = payload,
    }) catch |err| switch (err) {
        error.Canceled => error.Canceled,
        error.OutOfMemory => error.OutOfMemory,
        error.SignalDeliveryFailed => error.ActionDispatchFailed,
    };
}

fn signalLoop(host: *const Host, allocator: Allocator, io: Io) control.signal_delivery.Error!void {
    var after: u64 = 0;
    while (true) {
        if (host.delivery.driver.sweep(allocator, io, host.delivery.claim, after, 16, .{
            .context = null,
            .record = signalEvent,
        })) |page| {
            after = page.after;
        } else |err| switch (err) {
            error.SignalDeliveryFailed => std.log.warn("Markdown signal inbox {t}", .{err}),
            else => return err,
        }
        try Io.sleep(io, .fromMilliseconds(host.worker.sweep_interval_ms), .awake);
    }
}

fn signalEvent(_: ?*anyopaque, sequence: u64, event: control.signal_delivery.Observation) void {
    if (event == .failed) std.log.warn("Markdown signal delivery failed sequence={d}", .{sequence});
}
