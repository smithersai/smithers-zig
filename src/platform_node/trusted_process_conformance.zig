const std = @import("std");
const builtin = @import("builtin");
const node = @import("../platform_node.zig");
const bun = @import("../platform_bun.zig");
const capability = @import("../capability.zig");
const kernel = @import("../kernel.zig");
const journal = @import("../journal.zig");
const ledger = node.process_ledger;

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const Child = std.process.Child;
const allocator = std.testing.allocator;
const io = std.testing.io;
const supported = builtin.os.tag == .linux or builtin.os.tag == .macos;
const sleep_exe = if (builtin.os.tag == .macos) "/bin/sleep" else "/usr/bin/sleep";
const ls_exe = if (builtin.os.tag == .macos) "/bin/ls" else "/usr/bin/ls";
const pwd_exe = if (builtin.os.tag == .macos) "/bin/pwd" else "/usr/bin/pwd";

fn command(argv: []const []const u8) kernel.Command {
    return .{
        .argv = argv,
        .cwd = "nested",
        .stdout_limit = 1024,
        .stderr_limit = 1024,
        .timeout = .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(2) } },
    };
}

fn allow(_: ?*anyopaque, _: Allocator, _: Io, _: capability.Capability, _: std.json.Value) kernel.HostError!void {}

fn freeResult(result: std.process.RunResult) void {
    allocator.free(result.stdout);
    allocator.free(result.stderr);
}

test "trusted process executes literal approved argv in a pinned cwd and a replaced environment" {
    if (comptime !supported) return error.SkipZigTest;
    const Grants = struct {
        executable: []const u8,
        cwd: []const u8,
        checks: usize = 0,

        fn check(context: ?*anyopaque, _: Allocator, _: Io, claim: capability.Capability, _: std.json.Value) kernel.HostError!void {
            const grant: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidResource));
            const spawn = grant.checks % 2 == 0;
            if (claim.action != (if (spawn) capability.Action.@"proc:spawn" else .@"fs:read") or
                !std.mem.eql(u8, claim.resource, if (spawn) grant.executable else grant.cwd)) return error.PermissionDenied;
            grant.checks += 1;
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "nested");
    var path: [Dir.max_path_bytes]u8 = undefined;
    const length = try tmp.dir.realPath(io, &path);
    var root = try node.LocalFileSystem.init(allocator, io, path[0..length], .{});
    defer root.deinit();
    const cwd = try std.fs.path.join(allocator, &.{ root.rootPath(), "nested" });
    defer allocator.free(cwd);
    const env_exe = "/usr/bin/env";
    var ceiling = try capability.CapabilitySet.fromPatterns(allocator, &.{
        try capability.CapabilityPattern.init(.@"proc:spawn", env_exe),
        try capability.CapabilityPattern.init(.@"proc:spawn", pwd_exe),
        try capability.CapabilityPattern.init(.@"fs:read", cwd),
    });
    defer ceiling.deinit();
    var explicit: std.process.Environ.Map = .init(allocator);
    defer explicit.deinit();
    try explicit.put("SMITHERS_FIXTURE", "provided");
    var grants: Grants = .{ .executable = env_exe, .cwd = cwd };
    var direct: bun.TrustedProcess = .{
        .root = &root,
        .ceiling = &ceiling,
        .grants = .{ .context = &grants, .check = Grants.check },
        .program = .{ .argv = &.{env_exe}, .environment = &explicit },
    };
    try std.testing.expect(!direct.service().contained);
    var override = command(&.{env_exe});
    override.environment = &explicit;
    try std.testing.expectError(error.InvalidResource, direct.run(allocator, io, override));
    try std.testing.expectError(error.PermissionDenied, direct.run(allocator, io, command(&.{ env_exe, "unauthorized" })));
    try std.testing.expectEqual(@as(usize, 0), grants.checks);
    const environment = try direct.run(allocator, io, command(&.{env_exe}));
    defer freeResult(environment);
    try std.testing.expect(environment.term.success());
    try std.testing.expectEqualStrings("SMITHERS_FIXTURE=provided\n", environment.stdout);
    try std.testing.expectEqualStrings("", environment.stderr);
    direct.program = .{ .argv = &.{pwd_exe} };
    grants.executable = pwd_exe;
    const directory = try direct.run(allocator, io, command(&.{pwd_exe}));
    defer freeResult(directory);
    try std.testing.expect(directory.term.success());
    try std.testing.expectEqualStrings(cwd, std.mem.trimEnd(u8, directory.stdout, "\n"));
    try std.testing.expectEqual(@as(usize, 4), grants.checks);
}

test "trusted process separately bounds stdout and stderr and retains a nonzero exit status" {
    if (comptime !supported) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "nested");
    var path: [Dir.max_path_bytes]u8 = undefined;
    const length = try tmp.dir.realPath(io, &path);
    var root = try node.LocalFileSystem.init(allocator, io, path[0..length], .{});
    defer root.deinit();
    var ceiling = try capability.CapabilitySet.fromPatterns(allocator, &.{try capability.CapabilityPattern.init(.@"*", "**")});
    defer ceiling.deinit();
    const output = &.{ "/usr/bin/printf", "%s", "literal space ; $" };
    var direct: node.TrustedProcess = .{
        .root = &root,
        .ceiling = &ceiling,
        .grants = .{ .context = null, .check = allow },
        .program = .{ .argv = output },
    };
    var request = command(output);
    request.stdout_limit = 1;
    try std.testing.expectError(error.ResourceLimit, direct.run(allocator, io, request));
    request.stdout_limit = "literal space ; $".len;
    const printed = try direct.run(allocator, io, request);
    defer freeResult(printed);
    try std.testing.expect(printed.term.success());
    try std.testing.expectEqualStrings("literal space ; $", printed.stdout);
    try std.testing.expectEqualStrings("", printed.stderr);

    const unavailable = &.{ ls_exe, "smithers-fixture-missing" };
    direct.program = .{ .argv = unavailable };
    request = command(unavailable);
    request.stderr_limit = 0;
    try std.testing.expectError(error.ResourceLimit, direct.run(allocator, io, request));
    request.stderr_limit = 1024;
    const failed = try direct.run(allocator, io, request);
    defer freeResult(failed);
    try std.testing.expect(failed.term == .exited and failed.term.exited != 0);
    try std.testing.expectEqualStrings("", failed.stdout);
    try std.testing.expect(std.mem.indexOf(u8, failed.stderr, "smithers-fixture-missing") != null);
}

test "trusted process records timeout and cancellation only after reaping its direct child" {
    if (comptime !supported) return error.SkipZigTest;
    const Tracked = struct {
        fixture: Dir,
        ended_pipes: bool = false,
        started: Io.Event = .unset,
        polls: usize = 0,
        reaped: bool = false,
        claims: u8 = 0,

        fn now(_: ?*anyopaque, _: Io) i64 {
            return 1_800_000_000_101;
        }

        fn birth(context: ?*anyopaque, _: Allocator, _: Io, child: *const Child) ledger.Error!ledger.Birth {
            const tracked: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidProcessRecord));
            if (child.id == null) return error.ProcessIdentityUnavailable;
            tracked.claims += 1;
            return @splat(tracked.claims);
        }

        fn spawn(context: ?*anyopaque, run_allocator: Allocator, run_io: Io, options: std.process.SpawnOptions) node.ProcessError!Child {
            const tracked: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidResource));
            const native = node.ProcessPort.native;
            if (!tracked.ended_pipes) {
                const child = try native.spawn(native.context, run_allocator, run_io, options);
                tracked.started.set(run_io);
                return child;
            }
            const stdout = tracked.fixture.openFile(run_io, "empty", .{}) catch return error.HostUnavailable;
            errdefer stdout.close(run_io);
            const stderr = tracked.fixture.openFile(run_io, "empty", .{}) catch return error.HostUnavailable;
            errdefer stderr.close(run_io);
            var child = try native.spawn(native.context, run_allocator, run_io, options);
            child.stdout.?.close(run_io);
            child.stderr.?.close(run_io);
            child.stdout = stdout;
            child.stderr = stderr;
            return child;
        }

        fn poll(context: ?*anyopaque, run_io: Io, child: *Child) node.ProcessError!?Child.Term {
            const tracked: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidResource));
            tracked.polls += 1;
            const native = node.ProcessPort.native;
            return native.poll(native.context, run_io, child);
        }

        fn reap(context: ?*anyopaque, run_io: Io, child: *Child) node.ProcessError!void {
            const tracked: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidResource));
            const native = node.ProcessPort.native;
            try native.reap(native.context, run_io, child);
            tracked.reaped = child.id == null and child.stdout == null and child.stderr == null;
        }

        fn refuseAppend(_: *anyopaque, _: Io, _: journal.PreparedAppend, _: journal.Fence, _: journal.Fingerprint) journal.JournalError!journal.DurableReceipt {
            return error.SinkFailed;
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "nested");
    try tmp.dir.writeFile(io, .{ .sub_path = "empty", .data = "" });
    var path: [Dir.max_path_bytes]u8 = undefined;
    const length = try tmp.dir.realPath(io, &path);
    var root = try node.LocalFileSystem.init(allocator, io, path[0..length], .{});
    defer root.deinit();
    var ceiling = try capability.CapabilitySet.fromPatterns(allocator, &.{try capability.CapabilityPattern.init(.@"*", "**")});
    defer ceiling.deinit();
    var tracked: Tracked = .{ .fixture = tmp.dir, .ended_pipes = true };
    var memory: journal.MemoryStore = .init(allocator);
    defer memory.deinit();
    const log: journal.Journal = .{ .io = io, .store = memory.store(), .redactor = .structural, .digest = .standard };
    const argv = &.{ sleep_exe, "30" };
    const direct: node.TrustedProcess = .{
        .root = &root,
        .ceiling = &ceiling,
        .grants = .{ .context = null, .check = allow },
        .program = .{ .argv = argv },
        .port = .{ .context = &tracked, .spawn = Tracked.spawn, .poll = Tracked.poll, .reap = Tracked.reap },
        .tracker = .{
            .ledger = .{ .journal = log, .options = .{ .host_id = "tracked", .owner_pid = 1, .incarnation = "previous" } },
            .claim = .{ .context = &tracked, .birth = Tracked.birth },
            .clock = .{ .now = Tracked.now },
            .start = .observe_started,
        },
    };
    var request = command(argv);
    request.timeout.duration.raw = .fromMilliseconds(500);
    try std.testing.expectError(error.TimedOut, direct.run(allocator, io, request));
    try std.testing.expect(tracked.polls > 0 and tracked.reaped);

    tracked.ended_pipes = false;
    tracked.reaped = false;
    request.timeout.duration.raw = .fromSeconds(10);
    var task = try io.concurrent(node.TrustedProcess.run, .{ direct, allocator, io, request });
    defer if (task.cancel(io)) |result| freeResult(result) else |_| {};
    try tracked.started.waitTimeout(io, .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(2) } });
    try std.testing.expectError(error.Canceled, task.cancel(io));
    try std.testing.expect(tracked.reaped);
    try std.testing.expectEqual(2, tracked.claims);
    var page = try log.entries(allocator, .{ .run_id = "flows.host:tracked", .limit = 8 });
    defer page.deinit();
    try std.testing.expectEqual(4, page.entries.len);
    for (page.entries, 0..) |row, index| {
        try std.testing.expectEqualStrings(if (index % 2 == 0) "flows.host.process-spawned.v1" else "flows.host.process-exited.v1", row.event_type);
        try std.testing.expect(std.mem.indexOf(u8, row.payload_json, "1800000000101") != null);
        try std.testing.expect(std.mem.indexOf(u8, row.payload_json, "\"30\"") == null);
    }
    var successor = direct.tracker.?.ledger;
    successor.options.incarnation = "next";
    var orphaned = try successor.orphans(allocator, io);
    defer orphaned.deinit();
    try std.testing.expectEqual(0, orphaned.items.len);

    var refused = direct;
    var fault = log.store.vtable.*;
    fault.append = Tracked.refuseAppend;
    refused.tracker.?.ledger.journal.store.vtable = &fault;
    tracked.reaped = false;
    tracked.started = .unset;
    try std.testing.expectError(error.ProcessLedgerWriteFailed, refused.run(allocator, io, request));
    try std.testing.expect(tracked.reaped);
}

test "trusted process refuses a cwd substituted while its canonical grant was checked" {
    if (comptime !supported) return error.SkipZigTest;
    const Swap = struct {
        dir: Dir,
        started: bool = false,

        fn check(context: ?*anyopaque, _: Allocator, run_io: Io, claim: capability.Capability, _: std.json.Value) kernel.HostError!void {
            if (claim.action != .@"fs:read") return;
            const swap: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidResource));
            swap.dir.rename("nested", swap.dir, "parked", run_io) catch return error.HostUnavailable;
            swap.dir.createDirPath(run_io, "nested") catch return error.HostUnavailable;
        }

        fn spawn(context: ?*anyopaque, _: Allocator, _: Io, _: std.process.SpawnOptions) node.ProcessError!Child {
            const swap: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidResource));
            swap.started = true;
            return error.SpawnFailed;
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "nested");
    var path: [Dir.max_path_bytes]u8 = undefined;
    const length = try tmp.dir.realPath(io, &path);
    var root = try node.LocalFileSystem.init(allocator, io, path[0..length], .{});
    defer root.deinit();
    var ceiling = try capability.CapabilitySet.fromPatterns(allocator, &.{try capability.CapabilityPattern.init(.@"*", "**")});
    defer ceiling.deinit();
    var swap: Swap = .{ .dir = tmp.dir };
    var direct: node.TrustedProcess = .{
        .root = &root,
        .ceiling = &ceiling,
        .grants = .{ .context = &swap, .check = Swap.check },
        .program = .{ .argv = &.{pwd_exe} },
    };
    direct.port.context = &swap;
    direct.port.spawn = Swap.spawn;
    try std.testing.expectError(error.PermissionDenied, direct.run(allocator, io, command(&.{pwd_exe})));
    try std.testing.expect(!swap.started);
}

test "trusted process rejects Linux pre-exec failure and retains startup resource custody" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "plain-data", .data = "synthetic data\n" });
    const data = try tmp.dir.openFile(io, "plain-data", .{});
    defer data.close(io);
    var explicit: std.process.Environ.Map = .init(allocator);
    defer explicit.deinit();
    const native = node.ProcessPort.native;
    try std.testing.expectError(error.PermissionDenied, native.spawn(native.context, allocator, io, .{
        .exe = .{ .file = data },
        .argv = &.{"plain-data"},
        .cwd = .{ .dir = tmp.dir },
        .environ_map = &explicit,
        .stdin = .ignore,
        .stdout = .pipe,
        .stderr = .pipe,
    }));
}

test "prepared trusted process gates filesystem effects on a committed spawn receipt" {
    if (comptime !supported) return error.SkipZigTest;
    const Fixture = struct {
        dir: Dir,
        memory: *journal.MemoryStore,
        mode: enum { commit, refuse, move } = .commit,
        spawn_writes: usize = 0,
        next_birth: u8 = 0,
        marker: []const u8 = "nested/first",

        fn birth(context: ?*anyopaque, _: Allocator, _: Io, child: *const Child) ledger.Error!ledger.Birth {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidProcessRecord));
            if (child.id == null) return error.ProcessIdentityUnavailable;
            fixture.next_birth += 1;
            return @splat(fixture.next_birth);
        }

        fn append(context: *anyopaque, run_io: Io, event: journal.PreparedAppend, fence: journal.Fence, hash: journal.Fingerprint) journal.JournalError!journal.DurableReceipt {
            const fixture: *@This() = @ptrCast(@alignCast(context));
            if (std.mem.eql(u8, event.event_type, ledger.spawned_event_type)) {
                fixture.spawn_writes += 1;
                // This callback runs before the durable receipt can commit. A
                // marker at this point proves the target ran while unrecorded.
                fixture.dir.access(run_io, fixture.marker, .{}) catch |err| switch (err) {
                    error.FileNotFound => {
                        if (fixture.mode == .refuse) return error.SinkFailed;
                        if (fixture.mode == .move) {
                            fixture.dir.rename("nested", fixture.dir, "parked", run_io) catch return error.ProjectionFailed;
                            fixture.dir.createDirPath(run_io, "nested") catch return error.ProjectionFailed;
                        }
                        const destination = fixture.memory.store();
                        return destination.vtable.append(destination.context, run_io, event, fence, hash);
                    },
                    else => return error.ProjectionFailed,
                };
                return error.ProjectionFailed;
            }
            const destination = fixture.memory.store();
            return destination.vtable.append(destination.context, run_io, event, fence, hash);
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "nested");
    var path: [Dir.max_path_bytes]u8 = undefined;
    const length = try tmp.dir.realPath(io, &path);
    var root = try node.LocalFileSystem.init(allocator, io, path[0..length], .{});
    defer root.deinit();
    var ceiling = try capability.CapabilitySet.fromPatterns(allocator, &.{try capability.CapabilityPattern.init(.@"*", "**")});
    defer ceiling.deinit();
    var memory: journal.MemoryStore = .init(allocator);
    defer memory.deinit();
    var fixture: Fixture = .{ .dir = tmp.dir, .memory = &memory };
    var hooks = memory.store().vtable.*;
    hooks.append = Fixture.append;
    const log: journal.Journal = .{ .io = io, .store = .{ .context = &fixture, .vtable = &hooks }, .redactor = .structural, .digest = .standard };
    const exe = "/usr/bin/touch";
    const first = &.{ exe, "first" };
    var trusted: bun.TrustedProcess = .{
        .root = &root,
        .ceiling = &ceiling,
        .grants = .{ .context = null, .check = allow },
        .program = .{ .argv = first },
        .tracker = .{
            .ledger = .{ .journal = log, .options = .{ .host_id = "prepared", .owner_pid = 1, .incarnation = "before" } },
            .claim = .{ .context = &fixture, .birth = Fixture.birth },
        },
    };
    if (comptime builtin.os.tag != .linux) {
        try std.testing.expectError(error.ProcessPreparationUnavailable, trusted.run(allocator, io, command(first)));
        try std.testing.expectEqual(0, fixture.spawn_writes);
        try std.testing.expectError(error.FileNotFound, tmp.dir.access(io, "nested/first", .{}));
        return;
    }
    const spawned = try trusted.run(allocator, io, command(first));
    defer freeResult(spawned);
    try std.testing.expect(spawned.term.success());
    try tmp.dir.access(io, "nested/first", .{});

    fixture.mode = .refuse;
    fixture.marker = "nested/refused";
    const refused = &.{ exe, "refused" };
    trusted.program.argv = refused;
    try std.testing.expectError(error.ProcessLedgerWriteFailed, trusted.run(allocator, io, command(refused)));
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(io, "nested/refused", .{}));

    fixture.mode = .move;
    fixture.marker = "nested/moved";
    const moved = &.{ exe, "moved" };
    trusted.program.argv = moved;
    try std.testing.expectError(error.PermissionDenied, trusted.run(allocator, io, command(moved)));
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(io, "nested/moved", .{}));
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(io, "parked/moved", .{}));
    try std.testing.expectEqual(3, fixture.spawn_writes);
    try std.testing.expectEqual(3, fixture.next_birth);

    var history = try memory.store().vtable.entries(memory.store().context, io, allocator, .{ .run_id = "flows.host:prepared", .limit = 8 }, null);
    defer history.deinit();
    try std.testing.expectEqual(4, history.entries.len);
    for (history.entries, 0..) |entry, index| {
        try std.testing.expectEqualStrings(if (index % 2 == 0) ledger.spawned_event_type else ledger.exited_event_type, entry.event_type);
    }
}

test "prepared trusted process exits inert when its private control channel closes" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const exe = "/usr/bin/touch";
    const executable = try Dir.openFileAbsolute(io, exe, .{ .follow_symlinks = false, .allow_directory = false });
    defer executable.close(io);
    var environment: std.process.Environ.Map = .init(allocator);
    defer environment.deinit();
    const native = node.ProcessPort.native;
    const until: Io.Clock.Timestamp = .fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(2) });
    var staged = try native.prepare.?(native.context, allocator, io, .{
        .exe = .{ .file = executable },
        .cwd = .{ .dir = tmp.dir },
        .argv = &.{ exe, "marker" },
        .environ_map = &environment,
        .stdin = .ignore,
        .stdout = .pipe,
        .stderr = .pipe,
    }, until);
    errdefer native.reap(native.context, io, &staged.child) catch |err| std.log.err("reaping prepared fixture: {t}", .{err});
    staged.activation.close(&staged.activation.state, io);
    const term = while (until.durationFromNow(io).raw.nanoseconds > 0) {
        if (try native.poll(native.context, io, &staged.child)) |status| break status;
        try io.sleep(.fromMilliseconds(5), .awake);
    } else return error.TestUnexpectedResult;
    try std.testing.expect(term == .exited and term.exited == 126);
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(io, "marker", .{}));
}

test "trusted process live output redacts before display while captured bytes stay intact" {
    if (comptime !supported) return error.SkipZigTest;
    const output_stream = @import("../build/output_stream.zig");
    const Live = struct {
        text: std.ArrayList(u8) = .empty,

        fn write(context: ?*anyopaque, _: Io, stream: output_stream.Stream, text: []const u8) !void {
            const live: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidResource));
            if (stream != .stdout) return error.UnexpectedStderr;
            try live.text.appendSlice(allocator, text);
        }

        fn fail(_: ?*anyopaque, _: Io, _: output_stream.Stream, _: []const u8) !void {
            return error.SinkRefused;
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "nested");
    var path: [Dir.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPath(io, &path);
    var root = try node.LocalFileSystem.init(allocator, io, path[0..len], .{});
    defer root.deinit();
    var ceiling = try capability.CapabilitySet.fromPatterns(allocator, &.{try capability.CapabilityPattern.init(.@"*", "**")});
    defer ceiling.deinit();
    const raw = "password: 'synthetic first\nsynthetic second'\nfinished\n";
    const argv = &.{ "/usr/bin/printf", "%s", raw };
    const direct: node.TrustedProcess = .{
        .root = &root,
        .ceiling = &ceiling,
        .grants = .{ .context = null, .check = allow },
        .program = .{ .argv = argv },
    };
    var live: Live = .{};
    defer live.text.deinit(allocator);
    var observer = try output_stream.Observer.init(allocator, .{ .sink = .{ .context = &live, .write = Live.write } });
    defer observer.deinit();
    var request = command(argv);
    request.output = observer.port();
    const result = try direct.run(allocator, io, request);
    defer freeResult(result);
    try std.testing.expect(result.term.success());
    try std.testing.expectEqualStrings(raw, result.stdout);
    try std.testing.expectEqualStrings("", result.stderr);
    try std.testing.expectEqualStrings("password: '[REDACTED]'\nfinished\n", live.text.items);
    try std.testing.expect(observer.closed and observer.failure == null);

    var broken = try output_stream.Observer.init(allocator, .{ .sink = .{ .context = null, .write = Live.fail } });
    defer broken.deinit();
    request.output = broken.port();
    const fallback = try direct.run(allocator, io, request);
    defer freeResult(fallback);
    try std.testing.expect(fallback.term.success());
    try std.testing.expectEqualStrings(raw, fallback.stdout);
    try std.testing.expectEqual(error.SinkRefused, broken.failure.?);
}
