//! Private approved Markdown source replay through the native run claimant.
const std = @import("std");
const builtin = @import("builtin");
const session = @import("session.zig");
const artifacts = @import("../artifacts.zig");
const capability = @import("../capability.zig");
const catalog = @import("../codemode/catalog.zig");
const runner = @import("../codemode/runner.zig");
const crypto = @import("../crypto.zig");
const storage = @import("../engine_store.zig");
const harness = @import("../harness/session.zig");
const registry = @import("../registry.zig");
const historical = @import("../registry/historical_source.zig");
const restore = @import("../registry/execution_snapshot_restore.zig");
const runs = @import("../run_store.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const allocator = std.testing.allocator;
const io = std.testing.io;
const flow = "approved-markdown";
const declared_source: registry.Source = .{ .name = "project", .root = "/fixture/flows" };
const relative = "/approved/flow.mdx";
const original = "---\n{\"description\":\"Original declaration\",\"model\":\"fixture-seat\",\"capabilities\":[\"fs:read:fixture/original\"]}\n---\nOriginal reviewed prompt.\n";
const changed = "---\n{\"description\":\"Changed declaration\",\"model\":\"other-seat\",\"capabilities\":[\"fs:read:fixture/current\"]}\n---\nChanged prompt.\n";
const model = "fixture/model";
const claim: session.Claim = .{ .owner = .{ .host_id = "fixture-host", .pid = 12, .nonce = "fixture-owner" } };

const Fixture = struct {
    source: []const u8 = original,
    selected: restore.Restorer = undefined,
    alternate: restore.Restorer = undefined,
    manifests: [2]artifacts.Digest = undefined,
    tools: *const catalog.Catalog,
    model_id: []const u8 = "original-model",
    identities: [8]session.MarkdownIdentity = undefined,
    identity_count: usize = 0,
    archive_mode: enum { correct, missing, wrong } = .correct,
    retain: bool = true,
    wake_allowed: bool = false,
    grant: enum { normal, missing_tools, missing_model } = .normal,
    cancel: ?struct { store: runs.RunStore, run_id: []const u8 } = null,
    observed_scope: ?*const capability.CapabilitySet = null,
    open_calls: usize = 0,
    rendered: usize = 0,
    resolutions: usize = 0,
    releases: usize = 0,
    proposed: usize = 0,
    evaluated: usize = 0,

    fn project(arena: Allocator, host: Io, source: registry.Source, text: []const u8) registry.DiscoveryError!std.json.Value {
        const directory = try std.mem.concat(arena, u8, &.{ source.root, "/approved" });
        const digest = crypto.Digest.standard.digest(text) catch return error.Unknown;
        var projector: registry.markdown.Projector = .{ .frontmatter = registry.markdown.json_frontmatter };
        const service = projector.service();
        const output = try service.project(service.context, arena, host, .{
            .filename = "flow.mdx",
            .path = try std.mem.concat(arena, u8, &.{ source.root, relative }),
            .directory = directory,
            .root = source.root,
            .path_name = flow,
            .metadata = text,
            .content_digest = digest,
            .source = source,
        });
        return output.descriptor orelse error.ReadFailed;
    }

    fn scan(context: ?*anyopaque, arena: Allocator, host: Io, source: registry.Source) registry.DiscoveryError!registry.SourceScan {
        const fixture: *Fixture = @ptrCast(@alignCast(context.?));
        return .{ .entries = try arena.dupe(std.json.Value, &.{try project(arena, host, source, fixture.source)}) };
    }

    fn read(context: ?*anyopaque, arena: Allocator, host: Io, root: []const u8, path: []const u8, limit: usize) registry.RegistryError![]u8 {
        const fixture: *Fixture = @ptrCast(@alignCast(context.?));
        try host.checkCancel();
        if (!same(root, declared_source.root) or !same(path, "/fixture/flows" ++ relative) or limit < fixture.source.len)
            return error.BodyUnavailable;
        return arena.dupe(u8, fixture.source);
    }

    fn authority(context: ?*anyopaque, arena: Allocator, host: Io, id: session.MarkdownIdentity) session.AgentSessionError!capability.CapabilitySet {
        const fixture: *Fixture = @ptrCast(@alignCast(context.?));
        try host.checkCancel();
        if (!same(id.plan_id, "reviewed") or !same(id.flow, flow)) return error.CapabilityOutsideGrant;
        const wanted = capability.parsePattern("fs:read:fixture/original") catch return error.InvalidDescriptor;
        const foreign = capability.parsePattern("fs:read:fixture/current") catch return error.InvalidDescriptor;
        const provider = capability.parsePattern("model:call:" ++ model) catch return error.InvalidDescriptor;
        const patterns: []const capability.CapabilityPattern = switch (fixture.grant) {
            .normal => &.{ wanted, foreign, provider },
            .missing_tools => &.{ foreign, provider },
            .missing_model => &.{wanted},
        };
        return capability.CapabilitySet.fromPatterns(arena, patterns) catch |err| switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            else => error.CapabilityOutsideGrant,
        };
    }

    fn bind(context: ?*anyopaque, _: Allocator, host: Io, id: session.MarkdownIdentity, entry: registry.Descriptor, bytes: []const u8) session.AgentSessionError!?artifacts.Digest {
        const fixture: *Fixture = @ptrCast(@alignCast(context.?));
        try host.checkCancel();
        if (!fixture.retain) return null;
        if (!same(entry.name, flow) or !same(entry.root, declared_source.root) or !same(bytes, original) or fixture.identity_count == fixture.identities.len)
            return error.InvalidDescriptor;
        fixture.identities[fixture.identity_count] = id;
        fixture.identity_count += 1;
        return fixture.manifests[0];
    }

    fn open(context: ?*anyopaque, _: Allocator, host: Io, id: session.MarkdownIdentity, manifest: artifacts.Digest) historical.Error!?restore.Restorer {
        const fixture: *Fixture = @ptrCast(@alignCast(context.?));
        try host.checkCancel();
        fixture.open_calls += 1;
        if (!manifest.eql(fixture.manifests[0]) or fixture.archive_mode == .missing) return null;
        for (fixture.identities[0..fixture.identity_count]) |previous| {
            if (!same(previous.run_id, id.run_id) or !same(previous.plan_id, id.plan_id) or !same(previous.flow, id.flow) or
                !same(&previous.launch, &id.launch) or !same(&previous.execution, &id.execution)) continue;
            return if (fixture.archive_mode == .wrong) fixture.alternate else fixture.selected;
        }
        return null;
    }

    fn validate(context: ?*anyopaque, _: Allocator, host: Io, entry: registry.Descriptor, path: []const u8, modules: []const restore.Module) anyerror!void {
        const fixture: *Fixture = @ptrCast(@alignCast(context.?));
        try host.checkCancel();
        if (entry.body_kind != .Markdown or !std.mem.endsWith(u8, path, relative) or modules.len != 1 or modules[0].links.len != 0 or
            !same(modules[0].bytes, original) or !same(modules[0].source, original)) return error.CompilationChanged;
        if (fixture.cancel) |revoked| _ = try revoked.store.requestCancel(revoked.run_id, 5);
    }

    fn lockfiles(context: ?*anyopaque, arena: Allocator, host: Io) anyerror![64]u8 {
        const root: *const Io.Dir = @ptrCast(@alignCast(context.?));
        const reader: registry.lockfiles.Reader = .{ .root = root.*, .digest = .standard };
        return reader.measure(arena, host);
    }

    fn render(context: ?*anyopaque, arena: Allocator, host: Io, entry: registry.Descriptor, bytes: []const u8, input: std.json.Value) session.AgentSessionError![]const u8 {
        const fixture: *Fixture = @ptrCast(@alignCast(context.?));
        if (!same(try registry.descriptor.requiredString(entry.value, "description"), "Original declaration") or !same(bytes, original))
            return error.EnvelopeMismatch;
        fixture.rendered += 1;
        const render_prompt = session.Renderer.markdown;
        return render_prompt.render(render_prompt.context, arena, host, entry, bytes, input);
    }

    fn scopedSeat(context: ?*anyopaque, arena: Allocator, host: Io, request: session.ScopedSeatRequest) session.AgentSessionError!session.ScopedSeat {
        const fixture: *Fixture = @ptrCast(@alignCast(context.?));
        const resource = capability.Capability.init(.@"fs:read", "fixture/current") catch return error.InvalidDescriptor;
        if (request.tool_authority.allows(resource)) return error.CapabilityOutsideGrant;
        const seat = try resolve(context, arena, host, request.identity.run_id, request.name, request.descriptor);
        fixture.observed_scope = request.tool_authority;
        return .{ .seat = seat, .model_resource = model };
    }

    fn resolve(context: ?*anyopaque, _: Allocator, _: Io, _: []const u8, name: []const u8, entry: registry.Descriptor) session.AgentSessionError!session.Seat {
        const fixture: *Fixture = @ptrCast(@alignCast(context.?));
        if (!same(name, "fixture-seat") or !same(entry.root, declared_source.root) or
            !same(try registry.descriptor.requiredString(entry.value, "description"), "Original declaration")) return error.SeatUnresolved;
        fixture.resolutions += 1;
        return .{
            .model_id = fixture.model_id,
            .context_window_tokens = 8192,
            .author = .{ .context = fixture, .propose = propose },
            .evaluator = .{ .context = fixture, .run = evaluate },
            .tools = fixture.tools,
            .release = .{ .context = fixture, .close = close },
        };
    }

    fn close(context: ?*anyopaque, _: Io) void {
        const fixture: *Fixture = @ptrCast(@alignCast(context.?));
        fixture.observed_scope = null;
        fixture.releases += 1;
    }

    fn propose(context: ?*anyopaque, _: Allocator, _: Io, input: harness.Request) harness.HarnessError!harness.Proposal {
        const fixture: *Fixture = @ptrCast(@alignCast(context.?));
        if (input.frame != 0 or !std.mem.startsWith(u8, input.task, "Original reviewed prompt.\n") or
            std.mem.indexOf(u8, input.task, "/fixture/flows/approved") == null or !std.mem.endsWith(u8, input.task, "checked arguments")) return error.InvalidState;
        fixture.proposed += 1;
        return .{ .source_reply = "\x60\x60\x60zig\npub fn main() void {}\n\x60\x60\x60" };
    }

    fn evaluate(context: *const anyopaque, alloc: Allocator, _: Io, id: []const u8, frame: u32, script: runner.Script) runner.ScriptFailure!runner.OwnedOutcome {
        const fixture: *Fixture = @ptrCast(@alignCast(@constCast(context)));
        if (frame != 0 or !same(script.text, "pub fn main() void {}")) return error.ReplayDivergence;
        if (same(id, "retained")) {
            const scope = fixture.observed_scope orelse return error.ReplayDivergence;
            if (!scope.allows(.{ .action = .@"fs:read", .resource = "fixture/original" }) or
                scope.allows(.{ .action = .@"fs:read", .resource = "fixture/current" })) return error.ReplayDivergence;
        }
        fixture.evaluated += 1;
        if (!fixture.wake_allowed) return error.ApprovalRequired;
        const arena = try alloc.create(std.heap.ArenaAllocator);
        arena.* = .init(alloc);
        return .{ .arena = arena, .value = .{ .done = .{ .integer = 17 } } };
    }

    fn unusedTool(_: ?*anyopaque, _: Allocator, _: Io, _: std.json.Value, _: catalog.CallSlot) runner.ScriptFailure!catalog.Result {
        return error.ToolDenied;
    }

    fn now(_: ?*anyopaque, _: Io) i64 {
        return 5;
    }
};

fn same(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}

test "standalone Markdown session reopens only its private approved source through the exact run fence" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.SkipZigTest;
    var scratch = std.testing.tmpDir(.{});
    defer scratch.cleanup();
    const runtime = artifacts.runtime(io, .standard);
    var cas = try artifacts.filesystem.FileStore.open(runtime, scratch.dir, "objects", .{ .max_blob_bytes = .limited(256 * 1024) });
    defer cas.deinit(runtime);
    var tools = try catalog.Catalog.make(allocator, .standard, &.{});
    defer tools.deinit();
    var fixture: Fixture = .{ .tools = &tools };
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const memory = arena.allocator();
    var directories: [2]Io.Dir = undefined;
    var opened: usize = 0;
    defer for (directories[0..opened]) |directory| directory.close(io);
    var execution: [64]u8 = undefined;
    for ([_][]const u8{ "private-original", "private-other" }, 0..) |index, pos| {
        try scratch.dir.createDir(io, index, .default_dir);
        const directory = try scratch.dir.openDir(io, index, .{ .follow_symlinks = false });
        directories[pos] = directory;
        opened += 1;
        const reader: restore.Restorer = .{
            .reader = .{ .executions = directory, .store = cas.store(), .runtime = runtime, .digest = .standard },
            .lockfiles = .{ .context = &scratch.dir, .measure = Fixture.lockfiles },
            .validator = .{ .context = &fixture, .verify = Fixture.validate },
        };
        var lease: registry.snapshot_lease.Service = .{ .root = directory, .entropy = .system };
        const publisher: registry.execution_snapshot_publish.Publisher = .{
            .executions = directory,
            .store = cas.store(),
            .runtime = runtime,
            .digest = .standard,
            .lockfiles = reader.lockfiles,
            .validator = reader.validator,
            .lease = lease.asPublisherLease(),
            .random = .system,
        };
        var source = declared_source;
        if (pos != 0) source.root = "/relocated/flows";
        const entry = try std.mem.concat(memory, u8, &.{ source.root, relative });
        const pinned = try publisher.pin(allocator, .{
            .descriptor = try Fixture.project(memory, io, source, original),
            .entry = entry,
            .entry_bytes = original,
            .modules = &.{.{ .path = entry, .bytes = original, .source = original }},
        });
        try std.testing.expect(pinned == .ok);
        fixture.manifests[pos] = pinned.ok.manifest;
        if (pos == 0) {
            execution = pinned.ok.execution;
            fixture.selected = reader;
        } else {
            try std.testing.expectEqual(execution, pinned.ok.execution);
            try std.testing.expect(!fixture.manifests[0].eql(pinned.ok.manifest));
            fixture.alternate = reader;
        }
    }
    const backend: storage.FileStore = .{ .directory = scratch.dir, .digest = .standard };
    const store: runs.RunStore = .{ .allocator = allocator, .io = io, .backend = backend.service(), .digest = .standard, .clock = .{ .context = null, .now_ms = Fixture.now } };
    const discovery: registry.Discovery = .{ .context = &fixture, .scan = Fixture.scan };
    const body: registry.BodyReader = .{ .context = &fixture, .read = Fixture.read };
    var live = try registry.Registry.init(allocator, io, .standard, discovery, body, &.{declared_source});
    defer live.deinit();
    const initial: session.AgentSession = .{
        .run_store = store,
        .registry = &live,
        .renderer = .{ .context = &fixture, .render = Fixture.render },
        .seats = .{ .context = &fixture, .resolve = Fixture.resolve },
    };
    var configured = initial;
    configured.markdown = .{
        .context = &fixture,
        .authority = Fixture.authority,
        .seats = .{ .context = &fixture, .resolve = Fixture.scopedSeat },
        .archive = .{ .context = &fixture, .bind = Fixture.bind, .open = Fixture.open },
    };
    var payload: std.json.ObjectMap = .empty;
    try payload.put(memory, "args", .{ .string = "checked arguments" });
    var launch: session.Launch = .{ .run_id = "legacy", .plan_id = "reviewed", .flow = flow, .execution_digest = execution, .seat = "fixture-seat", .payload = .{ .object = payload }, .limits = .{} };
    try std.testing.expectEqual(.accepted, try initial.launch(launch));
    const legacy = try configured.advance(launch.run_id, claim);
    try std.testing.expectEqual(.suspended, legacy.status);
    var legacy_row = try store.get(launch.run_id);
    defer legacy_row.deinit();
    try std.testing.expect(std.mem.indexOf(u8, legacy_row.row().stateJson, "\"markdown\":") == null);

    launch.run_id = "retained";
    try std.testing.expectEqual(.accepted, try configured.launch(launch));
    try std.testing.expectEqual(.accepted, try configured.launch(launch));
    var retained_row = try store.get(launch.run_id);
    defer retained_row.deinit();
    const document = try std.json.parseFromSliceLeaky(std.json.Value, memory, retained_row.row().stateJson, .{});
    const receipt = document.object.get("markdown").?;
    const prompt = try crypto.Digest.standard.digest("Original reviewed prompt.\n");
    try std.testing.expectEqual(@as(i64, 2), document.object.get("version").?.integer);
    try std.testing.expectEqualStrings(&fixture.manifests[0].text(), try registry.descriptor.requiredString(receipt, "receipt"));
    try std.testing.expectEqualStrings(&prompt, try registry.descriptor.requiredString(receipt, "prompt_digest"));
    const parked = try configured.advance(launch.run_id, claim);
    try std.testing.expectEqual(.suspended, parked.status);
    try std.testing.expectEqual(@as(usize, 0), fixture.open_calls);
    launch.run_id = "late-revocation";
    try std.testing.expectEqual(.accepted, try configured.launch(launch));
    launch.run_id = "no-receipt";
    fixture.retain = false;
    try std.testing.expectEqual(.accepted, try configured.launch(launch));
    fixture.retain = true;
    try std.testing.expectEqual(@as(usize, 2), fixture.identity_count);
    try std.testing.expectEqual(@as(usize, 4), fixture.rendered);

    fixture.source = changed;
    var newer_registry = try registry.Registry.init(allocator, io, .standard, discovery, body, &.{declared_source});
    defer newer_registry.deinit();
    var reopened = configured;
    reopened.registry = &newer_registry;
    launch.run_id = "new-launch";
    try std.testing.expectError(error.ExecutionChanged, reopened.launch(launch));
    var unknown = launch;
    unknown.flow = "missing-flow";
    try std.testing.expectEqual(.pending, try reopened.launch(unknown));
    try std.testing.expectError(error.ExecutionChanged, reopened.wake("legacy", claim, legacy.revision, .approval));
    try std.testing.expectError(error.ExecutionChanged, reopened.advance("no-receipt", claim));
    try std.testing.expectEqual(@as(usize, 0), fixture.open_calls);

    fixture.archive_mode = .missing;
    try std.testing.expectError(error.ExecutionChanged, reopened.wake("retained", claim, parked.revision, .approval));
    fixture.archive_mode = .wrong;
    try std.testing.expectError(error.ExecutionChanged, reopened.wake("retained", claim, parked.revision, .approval));
    fixture.archive_mode = .correct;
    fixture.grant = .missing_tools;
    try std.testing.expectError(error.CapabilityOutsideGrant, reopened.wake("retained", claim, parked.revision, .approval));
    fixture.grant = .missing_model;
    try std.testing.expectError(error.CapabilityOutsideGrant, reopened.wake("retained", claim, parked.revision, .approval));
    fixture.grant = .normal;
    fixture.model_id = "different-model";
    try std.testing.expectError(error.EnvelopeMismatch, reopened.wake("retained", claim, parked.revision, .approval));
    fixture.model_id = "original-model";
    var different_tools = try catalog.Catalog.make(allocator, .standard, &.{.{
        .name = "extra-fixture",
        .description = "An unused fixture tool",
        .capabilities = &.{},
        .invoke = Fixture.unusedTool,
    }});
    defer different_tools.deinit();
    fixture.tools = &different_tools;
    try std.testing.expectError(error.EnvelopeMismatch, reopened.wake("retained", claim, parked.revision, .approval));
    fixture.tools = &tools;
    try std.testing.expectEqual(parked, try reopened.inspect("retained"));

    fixture.cancel = .{ .store = store, .run_id = "late-revocation" };
    try std.testing.expectError(error.Canceled, reopened.advance("late-revocation", claim));
    fixture.cancel = null;
    var cancelled = try store.get("late-revocation");
    defer cancelled.deinit();
    try std.testing.expect(cancelled.row().snapshot.owner == null);
    try std.testing.expectEqual(@as(usize, 2), fixture.proposed);

    fixture.wake_allowed = true;
    _ = try reopened.wake("retained", claim, parked.revision, .approval);
    try std.testing.expectEqual(.completed, (try reopened.advance("retained", claim)).status);
    const outcome = (try reopened.result("retained")).?;
    defer outcome.deinit();
    try std.testing.expectEqual(@as(i64, 17), outcome.value.integer);
    try std.testing.expectEqual(@as(usize, 4), fixture.rendered);
    try std.testing.expectEqual(@as(usize, 2), fixture.proposed);
    try std.testing.expectEqual(@as(usize, 3), fixture.evaluated);
    try std.testing.expectEqual(fixture.resolutions, fixture.releases);
}
