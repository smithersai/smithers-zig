//! Framed synthetic caller and optional native Bubblewrap process fixture.
const std = @import("std");
const db = @import("../database.zig");
const journal = @import("../journal.zig");
const runs = @import("../run_store_upstream.zig");
const artifacts = @import("../artifacts.zig");
const hash = @import("../crypto.zig").Digest.standard;
const linux = @import("../codemode/linux.zig");
const runner = @import("../codemode/runner.zig");
const archive = @import("../time_travel/archive_migrations.zig");
const attempt = @import("action_attempt.zig");
const boundary = @import("action_boundary.zig");
const native = @import("step_boundary_native.zig");
const receipt = @import("step_boundary_tree_receipt.zig");
const copy_back = @import("step_boundary_copy_back.zig");
const mediation = @import("step_boundary_mediation.zig");
const code = @import("step_boundary_codemode.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const testing = std.testing;
const actor: runs.OwnerId = .{ .host_id = "mediated-code-fixture", .pid = 123, .nonce = "active" };
const flow = "Mediated code fixture";
const clock = 26_007;
const input_bytes = "seed";
const old_output = "older synthetic output";
const terminal_bytes = "{\"reply\":7,\"verified\":true}";
const oracle_bundle = "key1_1d043bc94cee440765deb3d1ef478857d284ea66dab900813e0ba3a4dc0dfa4a";
const success_frames =
    "{\"call\":{\"name\":\"workspace.read\",\"payload\":{\"path\":\"seed.txt\"}}}\n" ++
    "{\"call\":{\"name\":\"workspace.read\",\"payload\":{\"path\":\"missing.txt\"}}}\n" ++
    "{\"call\":{\"name\":\"workspace.probe\",\"payload\":{\"path\":\"seed.txt\"}}}\n" ++
    "{\"call\":{\"name\":\"workspace.write\",\"payload\":{\"path\":\"sub/out.txt\",\"bytesBase64\":\"b3V0\"}}}\n" ++
    "{\"call\":{\"name\":\"workspace.list\",\"payload\":{\"path\":\"sub\"}}}\n" ++
    "{\"call\":{\"name\":\"workspace.remove\",\"payload\":{\"path\":\"remove.txt\"}}}\n" ++
    "{\"outcome\":{\"_tag\":\"Done\",\"value\":{\"verified\":true,\"reply\":7}}}\n";
const replies = "\"c2VlZA==\"\nnull\ntrue\nnull\n[\"out.txt\"]\nnull\n";
const actual_program =
    \\const std = @import("std");
    \\const smithers = @import("smithers");
    \\pub fn main(init: std.process.Init) !void {
    \\    var buffer: [8192]u8 = undefined;
    \\    var input = std.Io.File.stdin().readerStreaming(init.io, &buffer);
    \\    var output = std.Io.File.stdout().writerStreaming(init.io, &.{});
    \\    const client: smithers.Client = .{ .input = &input.interface, .output = &output.interface };
    \\    const arena = init.arena.allocator();
    \\    const read = try client.call(arena, "workspace.read", .{ .path = "seed.txt" });
    \\    if (read != .string or !std.mem.eql(u8, read.string, "c2VlZA==")) return error.FixtureRead;
    \\    if (try client.call(arena, "workspace.read", .{ .path = "missing.txt" }) != .null) return error.FixtureMissing;
    \\    const probe = try client.call(arena, "workspace.probe", .{ .path = "seed.txt" });
    \\    if (probe != .bool or !probe.bool) return error.FixtureProbe;
    \\    if (try client.call(arena, "workspace.write", .{ .path = "sub/out.txt", .bytesBase64 = "b3V0" }) != .null) return error.FixtureWrite;
    \\    const list = try client.call(arena, "workspace.list", .{ .path = "sub" });
    \\    if (list != .array or list.array.items.len != 1 or list.array.items[0] != .string or
    \\        !std.mem.eql(u8, list.array.items[0].string, "out.txt")) return error.FixtureList;
    \\    if (try client.call(arena, "workspace.remove", .{ .path = "remove.txt" }) != .null) return error.FixtureRemove;
    \\    try client.done(.{ .verified = true, .reply = 7 });
    \\}
;
const failing_program =
    \\const std = @import("std");
    \\const smithers = @import("smithers");
    \\pub fn main(init: std.process.Init) !void {
    \\    var input = std.Io.File.stdin().readerStreaming(init.io, &.{});
    \\    var output = std.Io.File.stdout().writerStreaming(init.io, &.{});
    \\    const client: smithers.Client = .{ .input = &input.interface, .output = &output.interface };
    \\    try client.done(.{ .unused = true });
    \\    return error.SyntheticRuntimeFailure;
    \\}
;

const ExecuteLink = *const fn (Allocator, Io, code.Options, mediation.Binding, runner.Script, runner.Runner) code.Error!code.OwnedSealed;
const Case = enum {
    success,
    unknown_tool,
    invalid_payload,
    ungranted,
    refused,
    wrong_script_digest,
    successor,
    parked,
    trailing_frame,
    failed_after_done,
    cancelled_after_done,
    real_success,
    real_failure,

    fn expected(scenario: Case) ?code.Error {
        return switch (scenario) {
            .success, .real_success => null,
            .unknown_tool, .ungranted, .refused => error.ToolDenied,
            .wrong_script_digest => error.InvalidOutcome,
            .invalid_payload, .trailing_frame => error.InvalidFrame,
            .successor, .parked => error.NonterminalCodeModeOutcome,
            .failed_after_done, .real_failure => error.Runtime,
            .cancelled_after_done => error.Canceled,
        };
    }

    fn frames(scenario: Case) []const u8 {
        return switch (scenario) {
            .success, .failed_after_done, .cancelled_after_done => success_frames,
            .unknown_tool => "{\"call\":{\"name\":\"workspace.other\",\"payload\":{\"path\":\"seed.txt\"}}}\n",
            .invalid_payload => "{\"call\":{\"name\":\"workspace.write\",\"payload\":{\"path\":\"sub/out.txt\",\"bytesBase64\":\"Zh==\"}}}\n",
            .ungranted => "{\"call\":{\"name\":\"workspace.probe\",\"payload\":{\"path\":\"seed.txt\"}}}\n",
            .successor => "{\"outcome\":{\"_tag\":\"To\",\"script\":{\"text\":\"synthetic successor\"}}}\n",
            .parked => "{\"outcome\":{\"_tag\":\"Park\",\"reason\":{\"code\":\"event\",\"message\":\"synthetic pause\"}}}\n",
            .trailing_frame => success_frames ++ "{\"outcome\":{\"_tag\":\"Done\",\"value\":null}}\n",
            .refused, .wrong_script_digest, .real_success, .real_failure => "",
        };
    }
};

pub fn verify(writer: *db.DurableWriter, private: Dir, sandbox: ?*const linux.Sandbox, exchange: ExecuteLink) !void {
    try writer.write(.{ .context = null, .run = archive.initialize });
    const io = writer.io;
    const label = if (writer.client.dialect == .sqlite) "step-code-mode-sqlite" else "step-code-mode-postgres";
    const parent = try fresh(io, private, label);
    defer private.deleteTree(io, label) catch |err| std.log.err("mediated Code Mode fixture cleanup: {s}", .{@errorName(err)});
    defer parent.close(io);
    const fixtures = [_]Case{ .success, .unknown_tool, .invalid_payload, .ungranted, .refused, .wrong_script_digest, .successor, .parked, .trailing_frame, .failed_after_done, .cancelled_after_done };
    for (fixtures) |scenario| try runScenario(writer, parent, scenario, exchange, null);
    if (sandbox) |native_sandbox| {
        try native_sandbox.preflight(writer.allocator, io);
        try runScenario(writer, parent, .real_success, exchange, native_sandbox);
        try runScenario(writer, parent, .real_failure, exchange, native_sandbox);
    }
}

fn runScenario(writer: *db.DurableWriter, private: Dir, scenario: Case, exchange: ExecuteLink, sandbox_service: ?*const linux.Sandbox) !void {
    const io = writer.io;
    const allocator = writer.allocator;
    var temporary: std.heap.ArenaAllocator = .init(allocator);
    defer temporary.deinit();
    const arena = temporary.allocator();
    const run = try std.fmt.allocPrint(arena, "mediated-cm-{s}", .{@tagName(scenario)});
    const folder = try fresh(io, private, run);
    defer folder.close(io);
    const sandbox = try fresh(io, folder, "sandbox");
    defer sandbox.close(io);
    const dest = try fresh(io, folder, "destination");
    defer dest.close(io);
    const staging = try fresh(io, folder, "staging");
    defer staging.close(io);
    try sandbox.createDir(io, "sub", .fromMode(0o700));
    try dest.createDir(io, "sub", .fromMode(0o700));
    try writeFile(sandbox, io, "seed.txt", input_bytes, 0o600);
    try writeFile(sandbox, io, "remove.txt", "to remove", 0o600);
    try writeFile(dest, io, "seed.txt", input_bytes, 0o644);
    try writeFile(dest, io, "remove.txt", "to remove", 0o644);
    try writeFile(dest, io, "sub/out.txt", old_output, 0o644);
    const rt = artifacts.runtime(io, hash);
    const file_options: artifacts.filesystem.Options = .{ .max_blob_bytes = .limited(1024 * 1024) };
    var cas = try artifacts.filesystem.FileStore.open(rt, folder, "content", file_options);
    defer cas.deinit(rt);
    var baselines = try artifacts.filesystem.FileStore.open(rt, folder, "baselines", file_options);
    defer baselines.deinit(rt);
    var copies = try artifacts.filesystem.FileStore.open(rt, folder, "copies", file_options);
    defer copies.deinit(rt);
    var journal_dir = try artifacts.filesystem.FileStore.open(rt, folder, "receipts", mediation.Ledger.options());
    defer journal_dir.deinit(rt);
    var ledger: mediation.Ledger = .{ .store = &journal_dir, .digest = hash };
    const script = try runner.Script.make(hash, switch (scenario) {
        .real_success => actual_program,
        .real_failure => failing_program,
        else => "known synthetic framed fixture",
    });
    var fixture: Fixture = .{ .writer = writer, .sandbox = sandbox, .dest = dest, .scenario = scenario, .script = script.digest };
    const capture: native.Native = .{
        .workspace = .{ .root = dest },
        .confinement = .{ .context = &fixture, .check = Fixture.hostAccess },
        .store = cas.store(),
        .baselines = baselines.store(),
        .digest = hash,
    };
    const settlement = fixture.store(&capture, &ledger);
    const digest = try hash.digest(input_bytes);
    const request = try fixture.request(run, .{
        .mode = .hard,
        .reads = &.{ .{ .path = "seed.txt", .digest = &digest }, .{ .path = "missing.txt", .digest = "absent" } },
        .writes = &.{.{ .path = "sub/out.txt" }},
        .removes = &.{"remove.txt"},
    });
    var pending = try settlement.boundary_store.prepare(allocator, request);
    defer pending.deinit();
    const prepared = (boundary.recordOf(pending.value) orelse return error.FixtureFailed).preparation orelse return error.FixtureFailed;
    const options: code.Options = .{
        .mediator = .{
            .workspace = .{ .root = sandbox },
            .exclusivity = .{ .context = &fixture, .check = Fixture.access },
            .settlement = settlement,
            .ledger = &ledger,
        },
        .capabilities = if (scenario == .ungranted) code.Capabilities.initOne(.read) else .full,
        .authorizer = .{ .context = &fixture, .check = Fixture.authorize },
    };
    const binding: mediation.Binding = .{ .request = request, .prepared = prepared, .destination = try capture.workspace.identity(io) };
    var supplied = script;
    if (scenario == .wrong_script_digest) supplied.digest = @splat('a');
    const outcome = if (sandbox_service) |actual|
        code.execute(allocator, io, actual, options, binding, supplied)
    else
        exchange(allocator, io, options, binding, supplied, .{ .context = &fixture, .run_fn = Fixture.drive });
    if (scenario.expected()) |expected| {
        try testing.expectError(expected, outcome);
        try expectEmpty(io, journal_dir.root);
        try testing.expectEqual(@as(usize, 0), fixture.freezes);
        try testing.expectEqual(@as(usize, if (scenario == .wrong_script_digest) 0 else 1), fixture.authorizations);
        if (scenario == .refused or scenario == .wrong_script_digest) try testing.expectEqual(@as(usize, 0), fixture.openings);
        try expectFile(arena, io, dest, "sub/out.txt", old_output);
        return;
    }
    var sealed = try outcome;
    defer sealed.deinit();
    try testing.expectEqualStrings(terminal_bytes, sealed.sealed.input.result_json.?);
    try testing.expectEqual(@as(usize, 6), sealed.sealed.input.trace.events.len);
    try testing.expect(sealed.sealed.input.trace.events[1].read.digest == null);
    try testing.expect(fixture.freezes > 0);
    try testing.expectEqual(@as(usize, 1), fixture.authorizations);

    const controller: copy_back.Controller = .{ .settlement = settlement, .staging = staging, .checkpoint = &copies };
    const installed = try controller.apply(allocator, sealed.sealed.input, &sealed.sealed.reference);
    var promoted = settlement;
    promoted.verifiers = controller.verifiers();
    const preflight = try promoted.verifiers.preflight(promoted.verifiers.context, arena, io, &installed.id);
    try testing.expectEqual(@as(usize, 2), preflight.installations.len);
    try testing.expectEqual(try hash.hash(old_output), preflight.installations[1].before.?);
    const copied = try promoted.verifiers.copy_back(promoted.verifiers.context, arena, io, &installed.id);
    try testing.expectEqualStrings(oracle_bundle, &copied.bundle.text());
    var done = try promoted.settle(allocator, .{ .input = sealed.sealed.input, .references = .{
        .mediation = &sealed.sealed.reference,
        .preflight = &installed.id,
        .copy_back = &installed.id,
    } });
    defer done.deinit();
    try testing.expectEqualStrings(terminal_bytes, done.value.finished.state.succeeded.?);
    try expectFile(arena, io, dest, "sub/out.txt", "out");
    try testing.expectError(error.FileNotFound, dest.statFile(io, "remove.txt", .{ .follow_symlinks = false }));
}

const Fixture = struct {
    writer: *db.DurableWriter,
    sandbox: Dir,
    dest: Dir,
    scenario: Case,
    script: [64]u8,
    authorizations: usize = 0,
    openings: usize = 0,
    freezes: usize = 0,

    fn authorize(context: ?*anyopaque, io: Io, auth: code.Authorization) (Io.Cancelable || error{ ToolDenied, ApprovalRequired, AuthorizeUnavailable })!void {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.AuthorizeUnavailable));
        try io.checkCancel();
        fixture.authorizations += 1;
        if (fixture.scenario == .refused or !actor.eql(auth.binding.request.fence.scope.owner) or
            !std.mem.eql(u8, &fixture.script, &auth.script_digest) or
            auth.capabilities.count() != @as(usize, if (fixture.scenario == .ungranted) 1 else 5)) return error.ToolDenied;
    }

    fn drive(context: *const anyopaque, allocator: Allocator, io: Io, script: runner.Script, handler: runner.Handler) runner.ScriptFailure!runner.OwnedOutcome {
        const fixture: *const Fixture = @ptrCast(@alignCast(context));
        if (fixture.authorizations != 1 or fixture.openings == 0 or fixture.scenario == .refused or
            !std.mem.eql(u8, &script.digest, &fixture.script)) return error.RunnerUnavailable;
        var in: std.Io.Reader = .fixed(fixture.scenario.frames());
        var bytes: [512]u8 = undefined;
        var out: std.Io.Writer = .fixed(&bytes);
        var outcome = try runner.exchange(allocator, io, hash, &in, &out, handler, 10);
        errdefer outcome.deinit();
        if (fixture.scenario == .failed_after_done) return error.Runtime;
        if (fixture.scenario == .cancelled_after_done) return error.Canceled;
        if (fixture.scenario == .success and !std.mem.eql(u8, replies, out.buffered())) return error.InvalidOutcome;
        return outcome;
    }

    fn access(context: ?*anyopaque, io: Io, dir: Dir, _: [64]u8, phase: mediation.Phase) (Io.Cancelable || error{MediationAuthorityLost})!void {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.MediationAuthorityLost));
        try io.checkCancel();
        if (dir.handle != fixture.sandbox.handle or fixture.authorizations != 1) return error.MediationAuthorityLost;
        switch (phase) {
            .opening => fixture.openings += 1,
            .operation => {},
            .frozen => fixture.freezes += 1,
        }
    }

    fn hostAccess(context: ?*anyopaque, io: Io, dir: Dir, _: native.Access) (Io.Cancelable || error{UnsupportedBoundary})!void {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.UnsupportedBoundary));
        try io.checkCancel();
        if (dir.handle != fixture.dest.handle) return error.UnsupportedBoundary;
    }

    fn runsStore(fixture: *Fixture) runs.Store {
        return .{ .writer = fixture.writer, .clock = .{ .context = null, .now_ms = runTime }, .consensus = .sql, .transitions = .none };
    }

    fn store(fixture: *Fixture, capture: *const native.Native, ledger: *mediation.Ledger) receipt.Store {
        const history: attempt.History = .{
            .source = "mediated-codemode/fixture",
            .store = .{ .writer = fixture.writer, .consensus = .sql },
            .services = .{ .clock = .{ .context = null, .now = eventTime }, .digest = hash, .redactor = .structural },
        };
        const time = fixture.runsStore().clock;
        return .{
            .boundary_store = .{
                .attempts = .{ .history = history, .clock = time, .consensus = .sql },
                .publisher = .{ .journal_store = history.store, .journal_services = history.services, .clock = time, .consensus = .sql },
                .host = capture.service(),
            },
            .capture = capture,
            .verifiers = .{ .context = ledger, .mediation = mediation.Ledger.verify, .preflight = noPreflight, .copy_back = noCopyBack },
        };
    }

    fn request(fixture: *Fixture, run: []const u8, descriptor: boundary.Descriptor) !boundary.Request {
        const live = fixture.runsStore();
        try testing.expectEqual(.created, try live.apply(run, .{ .create = "{\"version\":1,\"flowName\":\"" ++ flow ++ "\",\"payload\":{}}" }));
        var seed = try live.get(fixture.writer.allocator, run);
        defer seed.deinit();
        const held = try live.apply(run, .{ .claim_and_own = .{ .claim = .{ .expected = seed.row.snapshot, .claimant = actor, .now_ms = clock } } });
        try testing.expectEqual(.activated, held.claim_and_own);
        return .{
            .fence = .{ .scope = .{ .execution = run, .flow = flow, .owner = actor }, .generation = 0 },
            .invocation = .{ .flow = flow, .run = run, .key = .{ .hash = @splat('b') }, .number = 1, .tier = .sealed },
            .descriptor = descriptor,
        };
    }
};

fn runTime(_: ?*anyopaque, _: Io) runs.RunStoreError!i64 {
    return clock;
}

fn eventTime(_: ?*anyopaque, _: Io) journal.JournalError!u64 {
    return clock;
}

fn noPreflight(_: ?*anyopaque, _: Allocator, _: Io, _: []const u8) receipt.VerifyError!receipt.commitments.Preflight {
    return error.ReceiptUnavailable;
}

fn noCopyBack(_: ?*anyopaque, _: Allocator, _: Io, _: []const u8) receipt.VerifyError!receipt.commitments.CopyBack {
    return error.ReceiptUnavailable;
}

fn fresh(io: Io, parent: Dir, name: []const u8) !Dir {
    try parent.createDir(io, name, .fromMode(0o700));
    return parent.openDir(io, name, .{ .follow_symlinks = false });
}

fn writeFile(dir: Dir, io: Io, path: []const u8, bytes: []const u8, mode: std.posix.mode_t) !void {
    const file = try dir.createFile(io, path, .{ .permissions = .fromMode(mode) });
    defer file.close(io);
    try file.setPermissions(io, .fromMode(mode));
    try file.writePositionalAll(io, bytes, 0);
}

fn expectFile(arena: Allocator, io: Io, dir: Dir, path: []const u8, expected: []const u8) !void {
    const bytes = try dir.readFileAlloc(io, path, arena, .limited(1024));
    defer arena.free(bytes);
    try testing.expectEqualStrings(expected, bytes);
}

fn expectEmpty(io: Io, dir: Dir) !void {
    const cursor = try dir.openDir(io, ".", .{ .iterate = true, .follow_symlinks = false });
    defer cursor.close(io);
    var iter = cursor.iterate();
    try testing.expect((try iter.next(io)) == null);
}
