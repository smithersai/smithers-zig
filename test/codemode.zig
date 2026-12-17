const std = @import("std");
const smithers = @import("smithers");
const options = @import("sandbox_options");
const runner = smithers.codemode;
const linux = smithers.linux_sandbox;

test "native harness version probes execute the pinned binary in Bubblewrap" {
    if (comptime @import("builtin").os.tag != .linux) return error.SkipZigTest;
    const detection = smithers.harness_detect;
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, ".local/bin");
    try tmp.dir.writeFile(io, .{ .sub_path = "host-marker", .data = "synthetic workspace data" });
    const executable = try std.Io.Dir.cwd().readFileAlloc(io, options.probe_fixture, allocator, .limited(1024 * 1024));
    defer allocator.free(executable);
    try tmp.dir.writeFile(io, .{ .sub_path = ".local/bin/claude", .data = executable, .flags = .{ .permissions = .fromMode(0o700) } });
    var buffer: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const size = try tmp.dir.realPath(io, &buffer);
    var root = try smithers.platform_node.LocalFileSystem.init(allocator, io, buffer[0..size], .{});
    defer root.deinit();
    var sandbox: detection.LinuxVersionSandbox = .{ .bubblewrap = options.bubblewrap };
    const program = try std.fs.path.join(allocator, &.{ root.rootPath(), ".local/bin/claude" });
    defer allocator.free(program);
    const file = try root.resolveForRead(allocator, io, program);
    defer file.release(file.context, io);
    const cwd = try root.resolveForRead(allocator, io, root.rootPath());
    defer cwd.release(cwd.context, io);
    const process = sandbox.service();
    const direct = try process.run(process.context, allocator, io, file, cwd, .{
        .argv = &.{ program, "--version" },
        .stdout_limit = detection.version_max_output,
        .stderr_limit = 0,
        .timeout = .{ .deadline = .fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(3) }) },
    });
    defer allocator.free(direct.stdout);
    defer allocator.free(direct.stderr);
    try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, direct.term);
    try std.testing.expectEqualStrings("\x1b[32mfixture v6.5.4\x1b[0m\n", direct.stdout);
    try std.testing.expectEqualStrings("", direct.stderr);
    var host: detection.NativeHost = .{
        .allocator = allocator,
        .roots = &.{&root},
        .home = root.rootPath(),
        .environment = &.{
            .{ .name = "SMITHERS_CLOUD_TOKEN", .value = "synthetic token" },
            .{ .name = "OPENAI_API_KEY", .value = "synthetic key" },
        },
        .process = process,
        .probe_directory = root.rootPath(),
    };
    var detected = try detection.detectHarnessesWith(allocator, io, host.service());
    defer detected.deinit();
    try std.testing.expectEqualStrings("6.5.4", detected.rows[0].version orelse return error.MissingSandboxedVersion);
}

const echo =
    \\const std = @import("std");
    \\const sdk = @import("smithers");
    \\pub fn main(init: std.process.Init) !void {
    \\    var buffer: [1024]u8 = undefined;
    \\    var input = std.Io.File.stdin().readerStreaming(init.io, &buffer);
    \\    var output = std.Io.File.stdout().writerStreaming(init.io, &.{});
    \\    const client: sdk.Client = .{ .input = &input.interface, .output = &output.interface };
    \\    const value = try client.call(init.arena.allocator(), "echo", 17);
    \\    try client.done(value);
    \\}
;

const checks =
    \\const std = @import("std");
    \\const sdk = @import("smithers");
    \\const os = std.os.linux;
    \\pub fn main(init: std.process.Init) !void {
    \\    var input: std.Io.Reader = .fixed("");
    \\    var output = std.Io.File.stdout().writerStreaming(init.io, &.{});
    \\    const client: sdk.Client = .{ .input = &input, .output = &output.interface };
    \\    const file = os.openat(os.AT.FDCWD, "/etc/hostname", .{}, 0);
    \\    const network = os.socket(os.AF.INET, os.SOCK.STREAM, 0);
    \\    try client.done(os.errno(file) == .NOSYS and os.errno(network) == .NOSYS);
    \\}
;

const forever =
    \\pub fn main() void {
    \\    while (true) asm volatile ("");
    \\}
;

const Harness = struct {
    allow: bool,
    calls: u32 = 0,
    complete: u32 = 0,
    failure: ?linux.Failure = null,
    compile_entered: std.Io.Event = .unset,
    tool_entered: std.Io.Event = .unset,
    tool_finished: std.Io.Event = .unset,
    wait_for_cancel: ?*std.Io.Event = null,

    fn observe(context: ?*anyopaque, _: [64]u8, phase: linux.Phase) void {
        const self: *@This() = @ptrCast(@alignCast(context.?));
        if (phase == .compile) self.compile_entered.set(std.testing.io);
        if (phase == .complete) self.complete += 1;
    }

    fn observeFailure(context: ?*anyopaque, _: [64]u8, event: linux.Failure) void {
        const self: *@This() = @ptrCast(@alignCast(context.?));
        self.failure = event;
    }

    fn call(context: ?*anyopaque, _: std.mem.Allocator, io: std.Io, request: runner.Request) runner.ScriptFailure!std.json.Value {
        const self: *@This() = @ptrCast(@alignCast(context.?));
        self.calls += 1;
        if (!self.allow or !std.mem.eql(u8, request.name, "echo") or request.ordinal != 0) return error.ToolDenied;
        self.tool_entered.set(io);
        defer self.tool_finished.set(io);
        if (self.wait_for_cancel) |hold| try hold.wait(io);
        return request.payload;
    }

    fn sandbox(self: *Harness, scratch: []const u8) linux.Sandbox {
        return .{
            .zig_root = options.zig_root,
            .bubblewrap = options.bubblewrap,
            .scratch = scratch,
            .digester = .standard,
            .observer = .{ .context = self, .event_fn = observe, .failure_fn = observeFailure },
        };
    }

    fn handler(self: *Harness) runner.Handler {
        return .{ .context = self, .call_fn = call };
    }

    fn authorize(_: ?*anyopaque, _: std.Io, request: smithers.chain.Authorization) smithers.chain.AuthorizeError!void {
        if (!std.mem.eql(u8, request.name, "echo")) return error.Denied;
    }

    fn tool(context: ?*anyopaque, arena: std.mem.Allocator, io: std.Io, payload: std.json.Value, slot: smithers.chain.catalog.CallSlot) runner.ScriptFailure!smithers.chain.catalog.Result {
        return .{ .value = try call(context, arena, io, .{ .name = "echo", .payload = payload, .ordinal = slot.key.ordinal }) };
    }
};

test "native code mode settles tools and enforces filesystem and socket restrictions" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDir(io, "scratch", .fromMode(0o700));
    const scratch_dir = try tmp.dir.openDir(io, "scratch", .{ .iterate = true, .follow_symlinks = false });
    defer scratch_dir.close(io);
    var path: [std.fs.max_path_bytes]u8 = undefined;
    const len = try scratch_dir.realPath(io, &path);
    var harness: Harness = .{ .allow = true };
    const sandbox = harness.sandbox(path[0..len]);
    try sandbox.preflight(allocator, io);
    const service = sandbox.runnerService();
    var first = try service.run(allocator, io, try runner.Script.make(.standard, echo), harness.handler());
    defer first.deinit();
    var second = try service.run(allocator, io, try runner.Script.make(.standard, checks), harness.handler());
    defer second.deinit();
    try std.testing.expectEqual(@as(i64, 17), first.value.done.integer);
    try std.testing.expect(second.value.done.bool);
    try std.testing.expectEqual(@as(u32, 1), harness.calls);
    try std.testing.expectEqual(@as(u32, 2), harness.complete);
    var entries = scratch_dir.iterateAssumeFirstIteration();
    try std.testing.expectEqual(null, try entries.next(io));
}

test "native Code Mode joins timed-out tools and preserves their uncertain durable call slots" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDir(io, "scratch", .fromMode(0o700));
    const scratch = try tmp.dir.openDir(io, "scratch", .{ .iterate = true, .follow_symlinks = false });
    defer scratch.close(io);
    var path: [std.fs.max_path_bytes]u8 = undefined;
    const len = try scratch.realPath(io, &path);
    var hold: std.Io.Event = .unset;
    var harness: Harness = .{ .allow = true, .wait_for_cancel = &hold };
    var sandbox = harness.sandbox(path[0..len]);
    sandbox.execution_timeout_ms = 1200;
    const script = try runner.Script.make(.standard, echo);
    const store: smithers.engine_store.FileStore = .{ .directory = tmp.dir, .digest = .standard };
    var catalog = try smithers.chain.catalog.Catalog.make(allocator, .standard, &.{.{
        .name = "echo",
        .description = "Echo after an interruptible wait",
        .capabilities = &.{},
        .invoke = Harness.tool,
        .context = &harness,
    }});
    defer catalog.deinit();
    const chain: smithers.chain.Chain = .{
        .interpreter = sandbox.runnerService(),
        .store = store.service(),
        .catalog = &catalog,
        .authorize = .{ .context = null, .check = Harness.authorize },
        .digest = .standard,
    };
    try std.testing.expectError(error.ResourceLimit, chain.runLink(allocator, io, "deadline-fixture", 0, script));
    try std.testing.expect(harness.tool_entered.isSet());
    try std.testing.expect(harness.tool_finished.isSet());
    try std.testing.expectEqual(@as(u32, 1), harness.calls);
    try std.testing.expectEqual(@as(u32, 0), harness.complete);
    const failure = harness.failure orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(.execute, failure.phase);
    try std.testing.expectEqual(error.ResourceLimit, failure.reason);
    try std.testing.expectError(error.CallUncertain, chain.runLink(allocator, io, "deadline-fixture", 0, script));
    try std.testing.expectEqual(@as(u32, 1), harness.calls);
    var entries = scratch.iterateAssumeFirstIteration();
    try std.testing.expectEqual(null, try entries.next(io));

    sandbox.execution_timeout_ms = 5001;
    try std.testing.expectError(error.ResourceLimit, sandbox.preflight(allocator, io));
    sandbox.execution_timeout_ms = 0;
    try std.testing.expectError(error.ResourceLimit, sandbox.runnerService().run(allocator, io, script, harness.handler()));
    try std.testing.expectEqual(@as(u32, 1), harness.calls);
}

test "native Code Mode keeps caller cancellation typed and cleans the exact compile or tool scope" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    for ([_]linux.Phase{ .compile, .execute }) |phase| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        try tmp.dir.createDir(io, "scratch", .fromMode(0o700));
        const scratch = try tmp.dir.openDir(io, "scratch", .{ .iterate = true, .follow_symlinks = false });
        defer scratch.close(io);
        var path: [std.fs.max_path_bytes]u8 = undefined;
        const len = try scratch.realPath(io, &path);
        var hold: std.Io.Event = .unset;
        var harness: Harness = .{ .allow = true, .wait_for_cancel = &hold };
        const sandbox = harness.sandbox(path[0..len]);
        const script = try runner.Script.make(.standard, echo);
        var job = try io.concurrent(runner.Runner.run, .{ sandbox.runnerService(), allocator, io, script, harness.handler() });
        var joined = false;
        defer if (!joined) {
            if (job.cancel(io)) |outcome| {
                var value = outcome;
                value.deinit();
            } else |err| {
                if (err != error.Canceled) std.log.err("cancel Code Mode fixture: {t}", .{err});
            }
        };
        const started = if (phase == .compile) &harness.compile_entered else &harness.tool_entered;
        try started.waitTimeout(io, .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(10) } });
        if (phase == .compile) try io.sleep(.fromMilliseconds(15), .awake);
        const result = job.cancel(io);
        joined = true;
        try std.testing.expectError(error.Canceled, result);
        const failure = harness.failure orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(phase, failure.phase);
        try std.testing.expectEqual(error.Canceled, failure.reason);
        try std.testing.expectEqual(phase == .execute, harness.tool_finished.isSet());
        try std.testing.expectEqual(@as(u32, 0), harness.complete);
        var entries = scratch.iterateAssumeFirstIteration();
        try std.testing.expectEqual(null, try entries.next(io));
    }
}

test "native code mode refuses compiler failures, unauthorized calls and exhausted execution" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDir(io, "scratch", .fromMode(0o700));
    const scratch_dir = try tmp.dir.openDir(io, "scratch", .{ .follow_symlinks = false });
    defer scratch_dir.close(io);
    var path: [std.fs.max_path_bytes]u8 = undefined;
    const len = try scratch_dir.realPath(io, &path);
    var harness: Harness = .{ .allow = false };
    const sandbox = harness.sandbox(path[0..len]);
    const service = sandbox.runnerService();
    for ([_][]const u8{ "pub fn main(", echo, forever }, [_]runner.ScriptFailure{ error.Compile, error.ToolDenied, error.ResourceLimit }, [_]linux.Phase{ .compile, .execute, .execute }) |source, err, phase| {
        try std.testing.expectError(err, service.run(allocator, io, try runner.Script.make(.standard, source), harness.handler()));
        const incident = harness.failure orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(phase, incident.phase);
        try std.testing.expectEqual(err, incident.reason);
        try std.testing.expect(incident.elapsed_ms >= 0);
    }
    try std.testing.expectEqual(@as(u32, 1), harness.calls);
    try std.testing.expectEqual(@as(u32, 0), harness.complete);
}

test "a durable agent compiles model-authored Zig and replays it after tool approval" {
    const Fixture = struct {
        calls: usize = 0,
        authorings: usize = 0,
        approval: bool = false,
        author: smithers.harness.session.Author = undefined,
        evaluator: smithers.harness.session.Evaluator = undefined,
        catalog: *const smithers.chain.catalog.Catalog = undefined,
        cell_chain: ?smithers.chain.Chain = null,
        const prompt = "Use the echo fixture.";

        fn cast(context: ?*anyopaque) *@This() {
            return @ptrCast(@alignCast(context.?));
        }

        fn authorize(context: ?*anyopaque, _: std.Io, request: smithers.chain.Authorization) smithers.chain.AuthorizeError!void {
            if (!std.mem.eql(u8, request.name, "echo")) return error.Denied;
            if (!cast(context).approval) return error.ApprovalRequired;
        }

        fn call(context: ?*anyopaque, _: std.mem.Allocator, _: std.Io, payload: std.json.Value, _: smithers.chain.catalog.CallSlot) runner.ScriptFailure!smithers.chain.catalog.Result {
            cast(context).calls += 1;
            return .{ .value = payload };
        }

        fn model(
            context: ?*anyopaque,
            _: std.mem.Allocator,
            _: std.Io,
            request: std.json.Value,
            sink: smithers.model.route.EventSink,
            _: ?smithers.model.route.Liveness,
        ) anyerror!?smithers.model.ModelError {
            const fixture = cast(context);
            fixture.authorings += 1;
            const model_id = request.object.get("modelId") orelse return error.TestUnexpectedResult;
            try std.testing.expectEqualStrings("test-model", model_id.string);
            try sink.receive(sink.context, .{ .@"text-delta" = .{ .id = "result", .text = "\x60\x60\x60zig\n" ++ echo ++ "\n\x60\x60\x60" } });
            try sink.receive(sink.context, .{ .settle = .{ .stopReason = .stop } });
            return null;
        }

        fn releaseFailed(_: ?*anyopaque, _: smithers.engine_store.StoreError) void {}

        fn resolveCell(context: ?*anyopaque, _: std.mem.Allocator, _: std.Io, request: smithers.agent.markdown_action.Request) smithers.engine.RuntimeError!smithers.agent.markdown_cell.Seat {
            const fixture = cast(context);
            if (!std.mem.eql(u8, request.prompt, prompt)) return error.ActionDispatchFailed;
            return .{
                .name = "fixture",
                .model = "test-model",
                .execution_digest = try smithers.crypto.Digest.standard.digest("fixture execution pin"),
                .author = fixture.author,
                .chain = fixture.cell_chain orelse return error.ActionDispatchFailed,
            };
        }

        fn wakeCell(context: ?*anyopaque, _: std.mem.Allocator, _: std.Io, request: smithers.agent.markdown_action.Request, _: u64, code: smithers.harness.session.ParkCode) smithers.engine.RuntimeError!bool {
            const value = request.resume_value orelse return false;
            return cast(context).approval and code == .approval and value == .bool and value.bool;
        }

        fn scan(_: ?*anyopaque, allocator: std.mem.Allocator, _: std.Io, _: smithers.registry.Source) smithers.registry.DiscoveryError!smithers.registry.SourceScan {
            const digest = smithers.crypto.Digest.standard.digest(prompt) catch return error.Unknown;
            const wire = try std.fmt.allocPrint(allocator,
                \\{{"name":"echo-flow","description":"Echo the fixture","path":"/fixtures/echo/flow.mdx",
                \\  "body":{{"_tag":"Markdown","path":"/fixtures/echo/flow.mdx","contentDigest":"{s}"}},
                \\  "input":{{"_tag":"None"}},"output":{{"_tag":"None"}},"effects":{{}},"frontmatter":{{}},
                \\  "flows":[],"capabilities":[],"model":{{"_id":"Option","_tag":"None"}},
                \\  "placement":{{"_id":"Option","_tag":"None"}},"modelInvocable":true,
                \\  "provenance":{{"root":"/fixtures","source":"local"}}}}
            , .{&digest});
            const entry = std.json.parseFromSliceLeaky(std.json.Value, allocator, wire, .{}) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.Unknown,
            };
            const values = try allocator.alloc(std.json.Value, 1);
            values[0] = entry;
            return .{ .entries = values };
        }

        fn read(_: ?*anyopaque, allocator: std.mem.Allocator, _: std.Io, _: []const u8, _: []const u8, _: usize) smithers.registry.RegistryError![]u8 {
            return allocator.dupe(u8, prompt);
        }

        fn render(_: ?*anyopaque, _: std.mem.Allocator, _: std.Io, _: smithers.registry.Descriptor, body: []const u8, _: std.json.Value) smithers.agent.AgentSessionError![]const u8 {
            return body;
        }

        fn resolve(context: ?*anyopaque, _: std.mem.Allocator, _: std.Io, _: []const u8, seat: []const u8, _: smithers.registry.Descriptor) smithers.agent.AgentSessionError!smithers.agent.Seat {
            if (!std.mem.eql(u8, seat, "fixture")) return error.SeatUnresolved;
            const fixture = cast(context);
            return .{ .model_id = "test-model", .context_window_tokens = 32000, .author = fixture.author, .evaluator = fixture.evaluator, .tools = fixture.catalog };
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path: [std.fs.max_path_bytes]u8 = undefined;
    try tmp.dir.createDir(io, "scratch", .fromMode(0o700));
    const scratch_dir = try tmp.dir.openDir(io, "scratch", .{ .follow_symlinks = false });
    defer scratch_dir.close(io);
    const len = try scratch_dir.realPath(io, &path);
    var sandbox_fixture: Harness = .{ .allow = true };
    const sandbox = sandbox_fixture.sandbox(path[0..len]);
    const files: smithers.engine_store.FileStore = .{ .directory = tmp.dir, .digest = .standard };
    var fixture: Fixture = .{};
    var catalog = try smithers.chain.catalog.Catalog.make(allocator, .standard, &.{.{
        .name = "echo",
        .description = "Return the fixture payload",
        .context = &fixture,
        .capabilities = &.{},
        .invoke = Fixture.call,
    }});
    defer catalog.deinit();
    const chain: smithers.chain.Chain = .{
        .interpreter = sandbox.runnerService(),
        .store = files.service(),
        .catalog = &catalog,
        .authorize = .{ .context = &fixture, .check = Fixture.authorize },
        .digest = .standard,
    };
    const route: smithers.model.route.Route = .{
        .id = "native-test",
        .provider_name = "synthetic",
        .protocol = smithers.model.openai_chat.standard.protocol(),
        .endpoint_options = .{ .url = "https://example.invalid/v1/chat/completions" },
        .auth = undefined,
        .transport = undefined,
        .permission = undefined,
    };
    var provider: smithers.model_host.Source = .{
        .model = .{ .context = &fixture, .provider_name = "synthetic", .stream = Fixture.model },
    };
    var author: smithers.harness.ModelAuthor = .{
        .route = &route,
        .source = &provider,
        .outcomes = .{
            .allocator = allocator,
            .io = io,
            .digest = .standard,
            .store = files.service(),
            .observer = .{ .context = null, .releaseFailed = Fixture.releaseFailed },
        },
        .model_id = "test-model",
    };
    fixture.author = author.author();
    fixture.evaluator = .durableChain(&chain);
    fixture.catalog = &catalog;
    fixture.cell_chain = chain;
    var registry = try smithers.registry.Registry.init(allocator, io, .standard, .{ .context = null, .scan = Fixture.scan }, .{ .context = null, .read = Fixture.read }, &.{.{ .name = "local", .root = "/fixtures" }});
    defer registry.deinit();
    var view = try registry.view();
    defer view.deinit();
    const digest = (try (try view.get("echo-flow")).executionDigest(allocator, .standard)).?;
    const session: smithers.agent.AgentSession = .{
        .run_store = .{
            .allocator = allocator,
            .io = io,
            .digest = .standard,
            .backend = files.service(),
            .clock = .{ .context = null, .now_ms = smithers.harness.session.Clock.standard.now },
        },
        .registry = &registry,
        .renderer = .{ .context = null, .render = Fixture.render },
        .seats = .{ .context = &fixture, .resolve = Fixture.resolve },
    };
    const id = "native-model-cell";
    const claim: smithers.agent.Claim = .{ .owner = .{ .host_id = "fixture", .nonce = "first", .pid = 1 } };
    try std.testing.expectEqual(.accepted, try session.launch(.{
        .run_id = id,
        .plan_id = "plan",
        .flow = "echo-flow",
        .execution_digest = digest,
        .seat = "fixture",
        .payload = .null,
        .limits = .{},
    }));
    const parked = try session.advance(id, claim);
    try std.testing.expectEqual(.suspended, parked.status);
    try std.testing.expectEqual(.approval, parked.wait.?);
    try std.testing.expectEqual(@as(usize, 0), fixture.calls);
    fixture.approval = true;
    _ = try session.wake(id, claim, parked.revision, .approval);
    try std.testing.expectEqual(.completed, (try session.advance(id, claim)).status);
    const result = (try session.result(id)).?;
    defer result.deinit();
    try std.testing.expectEqual(@as(i64, 17), result.value.integer);
    try std.testing.expectEqual(@as(usize, 1), fixture.calls);
    try std.testing.expectEqual(@as(usize, 1), fixture.authorings);
    try std.testing.expectEqual(@as(u32, 1), sandbox_fixture.complete);
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    var ceiling = try smithers.capability.CapabilitySet.fromPatterns(allocator, &.{});
    defer ceiling.deinit();
    var cells: smithers.agent.markdown_cell.Executor = .{
        .store = files.service(),
        .clock = .standard,
        .digest = .standard,
        .seats = .{ .context = &fixture, .resolve = Fixture.resolveCell },
        .wake = .{ .context = &fixture, .authorize = Fixture.wakeCell },
    };
    const drive = cells.service();
    var action: smithers.agent.markdown_action.Request = .{
        .execution_id = "reviewed-zig-graph",
        .step = try smithers.keys.deriveKey(arena, .standard, .{ .string = "reviewed-step" }),
        .attempt = 1,
        .lease_until_ms = std.Io.Clock.real.now(io).toMilliseconds() + 90_000,
        .fence = .{ .owner = claim.owner, .revision = 2 },
        .flow = "echo-flow",
        .seats = &.{"fixture"},
        .prompt = Fixture.prompt,
        .resume_value = null,
        .authority = &ceiling,
    };
    fixture.approval = false;
    const waiting = (try drive.run(drive.context, arena, io, action)).park;
    try std.testing.expectEqualStrings("approval", waiting.reason);
    try std.testing.expect(waiting.token != null);
    try std.testing.expectEqual(@as(usize, 1), fixture.calls);
    try std.testing.expectEqual(@as(usize, 2), fixture.authorings);
    fixture.approval = true;
    action.resume_value = .{ .bool = true };
    action.fence.revision += 1;
    try std.testing.expectEqual(@as(i64, 17), (try drive.run(drive.context, arena, io, action)).success.integer);
    try std.testing.expectEqual(@as(i64, 17), (try drive.run(drive.context, arena, io, action)).success.integer);
    try std.testing.expectEqual(@as(usize, 2), fixture.calls);
    try std.testing.expectEqual(@as(usize, 2), fixture.authorings);
    try std.testing.expectEqual(@as(u32, 2), sandbox_fixture.complete);
}

test "native Chain authoring replays a continuation in the real compiler sandbox" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    try temporary.dir.createDir(io, "scratch", .fromMode(0o700));
    const scratch = try temporary.dir.openDir(io, "scratch", .{ .iterate = true, .follow_symlinks = false });
    defer scratch.close(io);
    var path: [std.fs.max_path_bytes]u8 = undefined;
    const len = try scratch.realPath(io, &path);
    var harness: Harness = .{ .allow = true };
    const sandbox = harness.sandbox(path[0..len]);
    try smithers.chain.author.testing.runSandbox(allocator, io, &sandbox);
    var entries = scratch.iterateAssumeFirstIteration();
    try std.testing.expectEqual(null, try entries.next(io));
}

test "native Code Mode workspace evidence requires confirmed successful process exit" {
    const library = options.sqlite_library orelse return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    try temporary.dir.createDir(io, "scratch", .fromMode(0o700));
    const scratch = try temporary.dir.openDir(io, "scratch", .{ .iterate = true, .follow_symlinks = false });
    defer scratch.close(io);
    var path: [std.fs.max_path_bytes]u8 = undefined;
    const len = try scratch.realPath(io, &path);
    var harness: Harness = .{ .allow = true };
    const sandbox = harness.sandbox(path[0..len]);
    try smithers.engine_store_upstream.testing.runSandboxSqlite(allocator, io, library, temporary.dir, &sandbox);
    var entries = scratch.iterateAssumeFirstIteration();
    try std.testing.expectEqual(null, try entries.next(io));
}

test "native Chain lineage persists exact sandbox continuations and replays terminal results" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    try temporary.dir.createDir(io, "scratch", .fromMode(0o700));
    const scratch = try temporary.dir.openDir(io, "scratch", .{ .iterate = true, .follow_symlinks = false });
    defer scratch.close(io);
    var path: [std.fs.max_path_bytes]u8 = undefined;
    const len = try scratch.realPath(io, &path);
    var harness: Harness = .{ .allow = true };
    const sandbox = harness.sandbox(path[0..len]);
    try smithers.chain.lineage.testing.runSandbox(allocator, io, &sandbox);
    var entries = scratch.iterateAssumeFirstIteration();
    try std.testing.expectEqual(null, try entries.next(io));
}
