//! Opens the native Control gateway for an existing SQLite workspace.
const std = @import("std");
const smithers = @import("smithers");
const native_read = @import("native_read.zig");
const flow_discovery = @import("flow_discovery.zig");
const telemetry = @import("serve_telemetry.zig");
const shutdown = @import("serve_shutdown.zig");
const markdown_host = @import("serve_markdown.zig");
const gateway_actor: smithers.control.protocol.Actor = .{ .id = "gateway", .kind = "bearer" };

const Arguments = struct {
    state: []const u8,
    sqlite_library: []const u8,
    options: smithers.gateway.Options,
    writable: bool,
    allow_plan_decisions: bool,
    allow_node_decisions: bool,
    run_markdown: bool,
    flow_root: ?[]const u8,
    zoneinfo: ?[]const u8,
    execution_store: ?[]const u8,
    plan_store: ?[]const u8,
    otlp_ip: ?[]const u8,
    otlp_ca: ?[]const u8,

    fn parse(args: []const []const u8) !Arguments {
        var state: ?[]const u8 = null;
        var library: ?[]const u8 = null;
        var host: ?[]const u8 = null;
        var port: ?[]const u8 = null;
        var flow_root: ?[]const u8 = null;
        var zoneinfo: ?[]const u8 = null;
        var execution_store: ?[]const u8 = null;
        var plan_store: ?[]const u8 = null;
        var otlp_ip: ?[]const u8 = null;
        var otlp_ca: ?[]const u8 = null;
        var network = false;
        var writable = false;
        var allow_plan_decisions = false;
        var allow_node_decisions = false;
        var run_markdown = false;
        var index: usize = 0;
        while (index < args.len) {
            const option = args[index];
            index += 1;
            if (std.mem.eql(u8, option, "--listen")) {
                if (network) return error.InvalidArguments;
                network = true;
                continue;
            }
            if (std.mem.eql(u8, option, "--write-control")) {
                if (writable) return error.InvalidArguments;
                writable = true;
                continue;
            }
            if (std.mem.eql(u8, option, "--allow-plan-decisions")) {
                if (allow_plan_decisions) return error.InvalidArguments;
                allow_plan_decisions = true;
                continue;
            }
            if (std.mem.eql(u8, option, "--run-markdown")) {
                if (run_markdown) return error.InvalidArguments;
                run_markdown = true;
                continue;
            }
            if (std.mem.eql(u8, option, "--allow-node-decisions")) {
                if (allow_node_decisions) return error.InvalidArguments;
                allow_node_decisions = true;
                continue;
            }
            const flags = [_][]const u8{ "--state", "--sqlite-library", "--host", "--port", "--flow-root", "--zoneinfo", "--execution-store", "--plan-store", "--otlp-ip", "--otlp-ca" };
            const fields = [_]*?[]const u8{ &state, &library, &host, &port, &flow_root, &zoneinfo, &execution_store, &plan_store, &otlp_ip, &otlp_ca };
            const field = selected: {
                for (flags, fields) |flag, field| {
                    if (std.mem.eql(u8, option, flag)) break :selected field;
                }
                return error.InvalidArguments;
            };
            if (field.* != null or index == args.len or args[index].len == 0 or std.mem.startsWith(u8, args[index], "--")) return error.InvalidArguments;
            field.* = args[index];
            index += 1;
        }
        if (allow_plan_decisions and !writable) return error.InvalidArguments;
        if (allow_node_decisions and !run_markdown) return error.InvalidArguments;
        if (run_markdown and (!writable or flow_root == null or network)) return error.InvalidArguments;
        return .{
            .state = state orelse return error.MissingStatePath,
            .sqlite_library = library orelse return error.MissingSqliteLibrary,
            .writable = writable,
            .allow_plan_decisions = allow_plan_decisions,
            .allow_node_decisions = allow_node_decisions,
            .run_markdown = run_markdown,
            .flow_root = flow_root,
            .zoneinfo = zoneinfo,
            .execution_store = execution_store,
            .plan_store = plan_store,
            .otlp_ip = otlp_ip,
            .otlp_ca = otlp_ca,
            .options = .{
                .host = host orelse "127.0.0.1",
                .port = if (port) |value| try std.fmt.parseInt(u16, value, 10) else 3000,
                .listen = network,
            },
        };
    }
};

pub fn run(init: std.process.Init, output: *std.Io.Writer, version: []const u8, args: []const []const u8) !u8 {
    var arguments = try Arguments.parse(args);
    const io = init.io;
    const allocator = init.gpa;
    const digest: smithers.crypto.Digest = .standard;
    const clock = native_read.clock;
    const credential = init.environ_map.get("SMITHERS_TOKEN") orelse "";
    var bearer = if (credential.len == 0) null else try smithers.control.BearerAuthenticator.init(credential, gateway_actor, true, digest, clock);
    if (arguments.writable and bearer == null) return error.ControlCredentialRequired;
    if (bearer) |*auth| arguments.options.authorizer = .{ .context = auth, .accept = authorize };
    if (arguments.options.bindRefusal(false)) |refusal| return refused(output, refusal);
    const otlp = try telemetry.Configuration.parse(init.environ_map.get("OTEL_EXPORTER_OTLP_ENDPOINT"), arguments.otlp_ip, arguments.otlp_ca);

    var native: native_read.NativeRead = undefined;
    try native.initExisting(allocator, io, arguments.state, arguments.sqlite_library, !arguments.writable);
    defer native.deinit();
    try native.require("SELECT run_id, seq FROM flows_journal_events LIMIT 0");
    try native.require("SELECT run_id, seq FROM flows_journal_checkpoints LIMIT 0");
    var fence: smithers.journal.NativeConsensus = .{ .digest = digest };
    var history: smithers.journal.SqliteStore = .{ .writer = &native.writer, .consensus = fence.service() };
    defer history.deinit() catch |err| std.log.err("gateway journal close failed: {t}", .{err});
    const service = native.service();
    const cancel: smithers.control.cancel.Service = .{ .history = &history, .redactor = .structural, .store = service.store };
    if (arguments.writable) try cancel.initialize();
    const mutations = arguments.writable and try native.hasTable("control_mutations");
    const steer: ?smithers.control.steer.SqliteService = if (mutations)
        .{ .history = &history, .redactor = .structural, .store = service.store }
    else
        null;
    const signal: ?smithers.control.signal.SqliteService = if (mutations and try native.hasTable("control_signal_commands"))
        .{ .history = &history, .redactor = .structural, .store = service.store }
    else
        null;
    var discovery: flow_discovery.FlowDiscovery = undefined;
    if (arguments.flow_root) |path| try discovery.init(allocator, io, path);
    defer if (arguments.flow_root != null) discovery.deinit();
    var markdown_plans: smithers.control.markdown_registry.Adapter = undefined;
    const plan_ledger = mutations and try native.hasTable("control_tokens") and try native.hasTable("control_plans");
    const planner: ?smithers.control.plan_write.SqliteService = if (arguments.flow_root != null and plan_ledger and
        try native.hasTable("control_plan_keys") and try native.hasTable("control_sequences"))
    selected: {
        markdown_plans = .{ .registry = &discovery.registry, .digest = digest };
        break :selected .{
            .history = &history,
            .registry = markdown_plans.declarations(),
            .digest = digest,
            .redactor = .structural,
        };
    } else null;
    var delegations: [2]smithers.control.approval_authority.Delegation = undefined;
    var count: usize = 0;
    if (arguments.allow_plan_decisions) {
        delegations[count] = .{ .principal = gateway_actor, .scopes = &.{ .once, .run, .remembered }, .targets = &.{.Plan} };
        count += 1;
    }
    if (arguments.allow_node_decisions) {
        delegations[count] = .{ .principal = gateway_actor, .scopes = &.{.once}, .targets = &.{.Node} };
        count += 1;
    }
    if (count != 0 and !plan_ledger) return error.ControlPlanLedgerRequired;
    var approval_policy = if (count != 0) try smithers.control.approval_authority.Policy.init(allocator, delegations[0..count], null) else null;
    defer if (approval_policy) |*policy| policy.deinit();
    var decisions: ?smithers.control.plan_approval.SqliteService = if (approval_policy) |*policy| .{
        .history = &history,
        .policy = policy.service(),
        .clock = clock,
        .digest = digest,
        .redactor = .structural,
    } else null;
    const zone_root = if (arguments.zoneinfo) |path| try std.Io.Dir.openDirAbsolute(io, path, .{ .follow_symlinks = false }) else null;
    defer if (zone_root) |directory| directory.close(io);
    var zones: ?smithers.triggers.SystemTimezone = if (zone_root) |directory| .{ .allocator = allocator, .root = directory } else null;
    defer if (zones) |*system| system.deinit();
    const trigger_store: ?smithers.triggers.SqlStore = if (try native.hasTable("flows_triggers")) .{
        .writer = &native.writer,
        .clock = .system,
        .zones = if (zones) |*system| system.resolver() else .fixed_only,
    } else null;
    const execution_path: ?[]const u8 = if (arguments.execution_store) |file| file else if (try native.hasTable("flows_run_source")) arguments.state else null;
    var execution_db: native_read.AttachedReader = undefined;
    if (execution_path) |file| try execution_db.init(&native, file);
    defer if (execution_path != null) execution_db.deinit();
    const executions: ?smithers.control.SqlExecutions = if (execution_path != null) .{
        .writer = &execution_db.writer,
        .digest = digest,
        .redactor = .structural,
    } else null;
    var plan_db: native_read.AttachedReader = undefined;
    if (arguments.plan_store) |file| try plan_db.init(&native, file);
    defer if (arguments.plan_store != null) plan_db.deinit();
    const plans: ?smithers.control.plan_list.SqliteSource = if (arguments.plan_store != null)
        .{ .writer = &plan_db.writer }
    else if (try native.hasTable("control_plans"))
        .{ .writer = &native.writer }
    else
        null;
    const watch_service: smithers.control.watch.Service = .{
        .source = .{ .io = io, .store = history.service(), .redactor = .structural, .digest = digest },
        .catalog = native.catalog.service(),
        .plans = native.catalog.plans(),
    };
    var control: smithers.control.Mount = .{
        .service = service,
        .authenticator = if (bearer) |*auth| auth.service() else .{ .context = null, .authenticate = anonymous },
        .watch_service = watch_service,
        .cancel_service = if (arguments.writable) cancel.port() else null,
        .steer_service = if (steer) |*admission| admission.service() else null,
        .signal_service = if (signal) |*admission| admission.service() else null,
        .flow_source = if (arguments.flow_root != null) discovery.source() else null,
        .trigger_store = trigger_store,
        .execution_source = if (executions) |*engine| engine.service() else null,
        .plan_source = if (plans) |*archive| archive.service() else null,
        .planner = if (planner) |*configured| configured.service() else null,
        .plan_decisions = if (decisions) |*configured| configured.service() else null,
    };
    var projections: smithers.gateway.action_fact_watch.http.Mount = .{
        .service = .{ .source = watch_service },
        .authenticator = control.authenticator,
        .clock = clock,
    };
    control.fallback = projections.mounts();
    var markdown: markdown_host.Host = undefined;
    if (arguments.run_markdown) {
        if (planner == null or !try native.hasTable("control_run_resumes")) return error.ControlPlanLedgerRequired;
        try markdown.init(init, .{
            .registry = &discovery.registry,
            .pins = markdown_plans.pins(),
            .history = &history,
            .read = service,
            .backend = native.snapshots.service(),
            .actor = gateway_actor,
            .signal_inbox = signal != null,
            .approvals = if (arguments.allow_node_decisions) &decisions.? else null,
        });
        markdown.mount(&control);
    }
    defer if (arguments.run_markdown) markdown.deinit();
    var root: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const len = try std.Io.Dir.cwd().realPath(io, &root);
    const workspace_hash = try digest.digest(root[0..len]);
    var random: [16]u8 = undefined;
    try io.randomSecure(&random);
    const id = std.fmt.bytesToHex(random, .lower);
    const gateway = switch (try smithers.gateway.Gateway.init(arguments.options, .{
        .workspace_hash = &workspace_hash,
        .gateway_id = &id,
        .protocol_version = "1",
        .version = version,
    }, control.mounts())) {
        .ready => |server| server,
        .refused => |failure| return refused(output, failure),
    };
    const signals = if (otlp != null or arguments.run_markdown) try shutdown.Signals.install() else null;
    defer if (signals) |installed| installed.deinit();
    var telemetry_session: telemetry.Session = undefined;
    const headers = if (otlp != null) init.environ_map.get("OTEL_EXPORTER_OTLP_HEADERS") else null;
    try telemetry_session.init(allocator, io, otlp, headers, version);
    defer telemetry_session.deinit();
    var server = switch (try smithers.gateway.http.Server.listen(io, gateway, .{
        .observer = .{ .context = null, .failed = requestFailure },
        .tracing = telemetry_session.tracing(),
    })) {
        .ready => |server| server,
        .refused => |failure| return refused(output, failure),
    };
    defer server.close(io);
    try output.print("smithers-zig serve listening on http://{f}\n", .{server.address()});
    try output.flush();
    if (signals) |installed| {
        if (arguments.run_markdown) return installed.runTask(io, markdown_host.Host.serve, .{ &markdown, &server, allocator, io });
        return installed.run(&server, allocator, io, 8);
    }
    try server.run(allocator, io, 8);
    return 0;
}

fn refused(output: *std.Io.Writer, failure: smithers.gateway.GatewayError) !u8 {
    try output.print("{s}\n", .{failure.message});
    return 2;
}

fn authorize(context: ?*anyopaque, io: std.Io, request: smithers.gateway.Request, _: smithers.gateway.Route, _: smithers.gateway.route.Scope) error{Canceled}!bool {
    const bearer: *const smithers.control.BearerAuthenticator = @ptrCast(@alignCast(context orelse return false));
    try io.checkCancel();
    return bearer.verifies(request.authorization) catch |err| {
        std.log.warn("gateway bearer verification failed: {t}", .{err});
        return false;
    };
}

fn anonymous(_: ?*const anyopaque, _: std.mem.Allocator, io: std.Io, _: smithers.control.auth.Call) smithers.control.auth.AuthError!smithers.control.protocol.Access {
    try io.checkCancel();
    return .{ .principal = .{ .actor = .{ .id = "loopback", .kind = "anonymous" }, .stamped_at = 0 }, .sees_all_runs = true };
}

fn requestFailure(_: ?*anyopaque, stage: smithers.gateway.http.Stage, err: anyerror) void {
    std.log.warn("gateway HTTP {t} {t}", .{ stage, err });
}
