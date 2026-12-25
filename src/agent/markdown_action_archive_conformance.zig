//! Reviewed Markdown dispatch with retained CAS source and synthetic providers.
const std = @import("std");
const builtin = @import("builtin");
const action = @import("markdown_action.zig");
const cells = @import("markdown_cell.zig");
const session = @import("session.zig");
const artifacts = @import("../artifacts.zig");
const capability = @import("../capability.zig");
const claimed = @import("../claimed_runtime.zig");
const catalog = @import("../codemode/catalog.zig");
const chain = @import("../codemode/chain.zig");
const runner = @import("../codemode/runner.zig");
const crypto = @import("../crypto.zig");
const engine = @import("../engine.zig");
const storage = @import("../engine_store.zig");
const harness = @import("../harness/session.zig");
const plan = @import("../plan.zig");
const registry = @import("../registry.zig");
const historical = @import("../registry/historical_source.zig");
const restore = @import("../registry/execution_snapshot_restore.zig");
const runs = @import("../run_store.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const allocator = std.testing.allocator;
const io = std.testing.io;
const flow = "dispatch-fixture";
const original_directory = "/project/flows/original";
const live_directory = "/project/flows/current";
const original_text = "---\n{\"description\":\"Approved original\",\"model\":\"original-seat\",\"capabilities\":[\"fs:read:fixture/original\"]}\n---\nOriginal approved prompt.\n";
const live_text = "---\n{\"description\":\"Revised live\",\"model\":\"current-seat\",\"capabilities\":[\"fs:read:fixture/current\"]}\n---\nRevised current prompt.\n";
const model = "fixture/provider-model";
const declared_source: registry.Source = .{ .name = "project", .root = "/project/flows" };

const Fixture = struct {
    archive: restore.Restorer = undefined,
    approved: [64]u8 = undefined,
    chain: chain.Chain = undefined,
    approval: bool = true,
    provider_allowed: bool = true,
    expected: enum { live, archived } = .live,
    cancel: ?struct { store: runs.RunStore, id: []const u8 } = null,
    authorize_calls: usize = 0,
    validated: usize = 0,
    rendered: usize = 0,
    provider_calls: usize = 0,
    proposals: usize = 0,
    linked: usize = 0,

    fn projection(arena: Allocator, host: Io, source: registry.Source, retained: bool) registry.DiscoveryError!std.json.Value {
        const directory = if (retained) original_directory else live_directory;
        const contents = if (retained) original_text else live_text;
        const digest = crypto.Digest.standard.digest(contents) catch return error.Unknown;
        var projector: registry.markdown.Projector = .{ .frontmatter = registry.markdown.json_frontmatter };
        const port = projector.service();
        const value = try port.project(port.context, arena, host, .{
            .filename = "flow.mdx",
            .path = try std.fmt.allocPrint(arena, "{s}/flow.mdx", .{directory}),
            .directory = directory,
            .root = source.root,
            .path_name = flow,
            .metadata = contents,
            .content_digest = digest,
            .source = source,
        });
        return value.descriptor orelse error.ReadFailed;
    }

    fn scan(_: ?*anyopaque, arena: Allocator, host: Io, source: registry.Source) registry.DiscoveryError!registry.SourceScan {
        return .{ .entries = try arena.dupe(std.json.Value, &.{try projection(arena, host, source, false)}) };
    }

    fn read(_: ?*anyopaque, arena: Allocator, host: Io, root: []const u8, path: []const u8, limit: usize) registry.RegistryError![]u8 {
        try host.checkCancel();
        if (!std.mem.eql(u8, root, declared_source.root) or !std.mem.eql(u8, path, live_directory ++ "/flow.mdx") or live_text.len > limit)
            return error.BodyUnavailable;
        return arena.dupe(u8, live_text);
    }

    fn authorize(context: ?*anyopaque, _: Allocator, host: Io, requested: []const u8, expected: [64]u8) historical.Error!?restore.Restorer {
        const fixture: *Fixture = @ptrCast(@alignCast(context.?));
        try host.checkCancel();
        fixture.authorize_calls += 1;
        if (!fixture.approval or !std.mem.eql(u8, requested, flow) or !std.mem.eql(u8, &expected, &fixture.approved)) return null;
        return fixture.archive;
    }

    fn validate(context: ?*anyopaque, _: Allocator, host: Io, entry: registry.Descriptor, path: []const u8, modules: []const restore.Module) anyerror!void {
        const fixture: *Fixture = @ptrCast(@alignCast(context.?));
        try host.checkCancel();
        if (entry.body_kind != .Markdown or modules.len != 1 or modules[0].links.len != 0 or
            !std.mem.eql(u8, path, original_directory ++ "/flow.mdx") or !std.mem.eql(u8, original_text, modules[0].bytes)) return error.CompilationChanged;
        fixture.validated += 1;
        if (fixture.cancel) |revoked| _ = try revoked.store.requestCancel(revoked.id, 100);
    }

    fn locks(context: ?*anyopaque, arena: Allocator, host: Io) anyerror![64]u8 {
        const root: *const Io.Dir = @ptrCast(@alignCast(context.?));
        const reader: registry.lockfiles.Reader = .{ .root = root.*, .digest = .standard };
        return reader.measure(arena, host);
    }

    fn render(context: ?*anyopaque, arena: Allocator, host: Io, entry: registry.Descriptor, bytes: []const u8, payload: std.json.Value) session.AgentSessionError![]const u8 {
        const fixture: *Fixture = @ptrCast(@alignCast(context.?));
        const retained = fixture.expected == .archived;
        const expected = if (retained) "Approved original" else "Revised live";
        if (!std.mem.eql(u8, try registry.descriptor.requiredString(entry.value, "description"), expected) or
            !std.mem.eql(u8, bytes, if (retained) original_text else live_text)) return error.EnvelopeMismatch;
        fixture.rendered += 1;
        const renderer = session.Renderer.markdown;
        return renderer.render(renderer.context, arena, host, entry, bytes, payload);
    }

    fn resolve(context: ?*anyopaque, _: Allocator, host: Io, request: action.Request) engine.RuntimeError!cells.Seat {
        const fixture: *Fixture = @ptrCast(@alignCast(context.?));
        try host.checkCancel();
        const retained = fixture.expected == .archived;
        const seat = if (retained) "original-seat" else "current-seat";
        const directory = if (retained) original_directory else live_directory;
        const prefix = if (retained) "Original approved prompt.\n" else "Revised current prompt.\n";
        if (!std.mem.startsWith(u8, request.prompt, prefix) or std.mem.indexOf(u8, request.prompt, directory) == null or
            request.seats.len != 1 or !std.mem.eql(u8, request.seats[0], seat)) return error.ExecutionIdentityConflict;
        if (retained) {
            const ceiling = try request.toolAuthority();
            if (!ceiling.allows(.{ .action = .@"fs:read", .resource = "fixture/original" }) or
                ceiling.allows(.{ .action = .@"fs:read", .resource = "fixture/current" }) or
                ceiling.allows(.{ .action = .@"model:call", .resource = model })) return error.CapabilityOutsideGrant;
        } else if (request.executable_authority != null) return error.ExecutionIdentityConflict;
        fixture.provider_calls += 1;
        if (!fixture.provider_allowed or !request.authority.allows(.{ .action = .@"model:call", .resource = model }))
            return error.CapabilityOutsideGrant;
        return .{ .name = seat, .model = model, .execution_digest = @splat('a'), .author = .{ .context = context, .propose = propose }, .chain = fixture.chain };
    }

    fn propose(context: ?*anyopaque, _: Allocator, _: Io, _: harness.Request) harness.HarnessError!harness.Proposal {
        const fixture: *Fixture = @ptrCast(@alignCast(context.?));
        fixture.proposals += 1;
        return .{ .source_reply = "\x60\x60\x60zig\npub fn main() void {}\n\x60\x60\x60" };
    }

    fn interpret(context: *const anyopaque, output: Allocator, _: Io, script: runner.Script, _: runner.Handler) runner.ScriptFailure!runner.OwnedOutcome {
        const fixture: *Fixture = @ptrCast(@alignCast(@constCast(context)));
        if (!std.mem.eql(u8, script.text, "pub fn main() void {}")) return error.ReplayDivergence;
        fixture.linked += 1;
        const arena = try output.create(std.heap.ArenaAllocator);
        arena.* = .init(output);
        return .{ .arena = arena, .value = .{ .done = .{ .integer = 7 } } };
    }

    fn denyTool(_: ?*anyopaque, _: Io, _: chain.Authorization) chain.AuthorizeError!void {
        return error.Denied;
    }

    fn now(_: ?*anyopaque, _: Io) i64 {
        return 100;
    }

    fn observe(_: ?*anyopaque, _: []const u8, _: u64, _: engine.Status, _: usize) void {}
};

fn reviewPlan(arena: Allocator, seat: []const u8, stripped_prompt: []const u8) !plan.Plan {
    const prompt = try crypto.Digest.standard.digest(stripped_prompt);
    var fields: std.json.ObjectMap = .empty;
    try fields.put(arena, "action", .{ .string = flow });
    try fields.put(arena, "model", .{ .string = seat });
    try fields.put(arena, "promptDigest", .{ .string = &prompt });
    return plan.compile(allocator, .standard, .{ .plan_id = "reviewed-fixture", .flow = flow, .nodes = &.{.{ .id = flow, .material = .{ .body = .{ .object = fields } } }} });
}

test "Markdown action dispatch uses only the approved archive and rechecks the run fence and provider before work" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.SkipZigTest;
    var scratch = std.testing.tmpDir(.{});
    defer scratch.cleanup();
    try scratch.dir.createDir(io, "executions", .default_dir);
    const indexes = try scratch.dir.openDir(io, "executions", .{ .follow_symlinks = false });
    defer indexes.close(io);
    const artifact_runtime = artifacts.runtime(io, .standard);
    var files = try artifacts.filesystem.FileStore.open(artifact_runtime, scratch.dir, "object-store", .{ .max_blob_bytes = .limited(256 * 1024) });
    defer files.deinit(artifact_runtime);
    var fixture: Fixture = .{};
    fixture.archive = .{
        .reader = .{ .executions = indexes, .store = files.store(), .runtime = artifact_runtime, .digest = .standard },
        .lockfiles = .{ .context = &scratch.dir, .measure = Fixture.locks },
        .validator = .{ .context = &fixture, .verify = Fixture.validate },
    };

    var owned: std.heap.ArenaAllocator = .init(allocator);
    defer owned.deinit();
    const arena = owned.allocator();
    var lease: registry.snapshot_lease.Service = .{ .root = indexes, .entropy = .system };
    const writer: registry.execution_snapshot_publish.Publisher = .{
        .executions = indexes,
        .store = files.store(),
        .runtime = artifact_runtime,
        .digest = .standard,
        .lockfiles = fixture.archive.lockfiles,
        .validator = fixture.archive.validator,
        .lease = lease.asPublisherLease(),
        .random = .system,
    };
    const entry = original_directory ++ "/flow.mdx";
    const pinned = try writer.pin(allocator, .{
        .descriptor = try Fixture.projection(arena, io, declared_source, true),
        .entry = entry,
        .entry_bytes = original_text,
        .modules = &.{.{ .path = entry, .bytes = original_text, .source = original_text }},
    });
    try std.testing.expect(pinned == .ok);
    fixture.approved = pinned.ok.execution;
    fixture.validated = 0;

    var catalog_owner = try catalog.Catalog.make(allocator, .standard, &.{});
    defer catalog_owner.deinit();
    const backend: storage.FileStore = .{ .directory = scratch.dir, .digest = .standard };
    const run_store: runs.RunStore = .{ .allocator = allocator, .io = io, .backend = backend.service(), .digest = .standard, .clock = .{ .context = null, .now_ms = Fixture.now } };
    fixture.chain = .{ .interpreter = .{ .context = &fixture, .run_fn = Fixture.interpret }, .store = backend.service(), .catalog = &catalog_owner, .authorize = .{ .context = null, .check = Fixture.denyTool }, .digest = .standard };
    var cell_host: cells.Executor = .{ .store = backend.service(), .clock = .{ .context = null, .now = Fixture.now }, .digest = .standard, .seats = .{ .context = &fixture, .resolve = Fixture.resolve } };
    var registry_host = try registry.Registry.init(allocator, io, .standard, .{ .context = null, .scan = Fixture.scan }, .{ .context = null, .read = Fixture.read }, &.{declared_source});
    defer registry_host.deinit();
    var view = try registry_host.view();
    defer view.deinit();
    const current = (try (try view.get(flow)).executionDigest(allocator, .standard)).?;
    var handler: action.Action = .{ .registry = &registry_host, .store = run_store, .renderer = .{ .context = &fixture, .render = Fixture.render }, .executor = cell_host.service() };
    var grant = try capability.CapabilitySet.fromPatterns(allocator, &.{ try capability.parsePattern("fs:read:fixture/**"), try capability.parsePattern("model:call:" ++ model) });
    defer grant.deinit();
    var random = std.Random.DefaultPrng.init(7);
    const runtime: claimed.ClaimedRuntime = .{
        .run_store = run_store,
        .actions = handler.service(),
        .observer = .{ .context = null, .transition = Fixture.observe },
        .random = random.random(),
        .policy = .{ .initial_ms = 1, .factor = 2, .max_ms = 5, .max_attempts = 2 },
        .authority = &grant,
    };
    const claim: claimed.Claim = .{ .owner = .{ .host_id = "host", .pid = 42, .nonce = "fixture-owner" } };
    var payload: std.json.ObjectMap = .empty;
    try payload.put(arena, "args", .{ .string = "one paragraph" });
    var live = try reviewPlan(arena, "current-seat", "Revised current prompt.\n");
    defer live.deinit();
    var retained = try reviewPlan(arena, "original-seat", "Original approved prompt.\n");
    defer retained.deinit();
    var wrong_prompt = try reviewPlan(arena, "original-seat", "Different body.\n");
    defer wrong_prompt.deinit();
    var launch: runs.Launch = .{ .sequence = 1, .review = .{ .planId = live.plan_id, .planDigest = "approved-review", .executionDigest = &current } };

    _ = try runtime.admitLaunched("default-live", live, .{ .object = payload }, launch, null);
    try std.testing.expectEqual(.completed, try runtime.advance("default-live", live, claim));
    launch.sequence += 1;
    launch.review.?.executionDigest = &fixture.approved;
    _ = try runtime.admitLaunched("no-archive", retained, .{ .object = payload }, launch, null);
    try std.testing.expectError(error.ExecutionIdentityConflict, runtime.advance("no-archive", retained, claim));
    try std.testing.expectEqual(@as(usize, 0), fixture.authorize_calls);

    handler.archive = .{ .context = &fixture, .authorize = Fixture.authorize };
    fixture.expected = .archived;
    fixture.approval = false;
    launch.sequence += 1;
    _ = try runtime.admitLaunched("unapproved-archive", retained, .{ .object = payload }, launch, null);
    try std.testing.expectError(error.ExecutionIdentityConflict, runtime.advance("unapproved-archive", retained, claim));
    try std.testing.expectEqual(@as(usize, 0), fixture.validated);
    fixture.approval = true;

    launch.sequence += 1;
    const wrong_execution: [64]u8 = @splat('0');
    launch.review.?.executionDigest = &wrong_execution;
    _ = try runtime.admitLaunched("wrong-execution", retained, .{ .object = payload }, launch, null);
    try std.testing.expectError(error.ExecutionIdentityConflict, runtime.advance("wrong-execution", retained, claim));
    try std.testing.expectEqual(@as(usize, 0), fixture.validated);
    launch.review.?.executionDigest = &fixture.approved;
    launch.sequence += 1;
    _ = try runtime.admitLaunched("wrong-prompt", wrong_prompt, .{ .object = payload }, launch, null);
    try std.testing.expectError(error.ExecutionIdentityConflict, runtime.advance("wrong-prompt", wrong_prompt, claim));
    try std.testing.expectEqual(@as(usize, 1), fixture.validated);
    try std.testing.expectEqual(@as(usize, 1), fixture.rendered);

    launch.sequence += 1;
    fixture.cancel = .{ .store = run_store, .id = "late-run-fence" };
    _ = try runtime.admitLaunched("late-run-fence", retained, .{ .object = payload }, launch, null);
    try std.testing.expectError(error.RevisionConflict, runtime.advance("late-run-fence", retained, claim));
    fixture.cancel = null;
    try std.testing.expectEqual(@as(usize, 1), fixture.provider_calls);

    launch.sequence += 1;
    fixture.provider_allowed = false;
    _ = try runtime.admitLaunched("provider-refused", retained, .{ .object = payload }, launch, null);
    try std.testing.expectError(error.CapabilityOutsideGrant, runtime.advance("provider-refused", retained, claim));
    try std.testing.expectEqual(@as(usize, 1), fixture.proposals);
    fixture.provider_allowed = true;

    launch.sequence += 1;
    _ = try runtime.admitLaunched("model-grant-revoked", retained, .{ .object = payload }, launch, null);
    var no_model = try capability.CapabilitySet.fromPatterns(allocator, &.{try capability.parsePattern("fs:read:fixture/original")});
    defer no_model.deinit();
    var revoked = runtime;
    revoked.authority = &no_model;
    try std.testing.expectError(error.CapabilityOutsideGrant, revoked.advance("model-grant-revoked", retained, claim));
    try std.testing.expectEqual(@as(usize, 1), fixture.proposals);

    launch.sequence += 1;
    _ = try runtime.admitLaunched("approved-archive", retained, .{ .object = payload }, launch, null);
    try std.testing.expectEqual(.completed, try runtime.advance("approved-archive", retained, claim));
    try std.testing.expectEqual(@as(usize, 2), fixture.proposals);
    try std.testing.expectEqual(@as(usize, 2), fixture.linked);
    try std.testing.expectEqual(@as(usize, 4), fixture.provider_calls);
    try std.testing.expectEqual(@as(usize, 7), fixture.authorize_calls);
}
