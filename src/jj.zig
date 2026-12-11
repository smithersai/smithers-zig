//! Jujutsu repository operations over an injected, containment-aware command runner.
const std = @import("std");
const patch_paths = @import("jj_patch.zig");
pub const repository = @import("repository.zig");

const Allocator = std.mem.Allocator;
pub const minimum_version: std.SemanticVersion = .{ .major = 0, .minor = 39, .patch = 0 };

test {
    _ = repository;
}

pub const JjErrorCode = enum { not_installed, conflict, invalid_ref, snapshot_refused, stale_workspace, unsupported_version, unknown };
pub const JjError = Allocator.Error || std.Io.Cancelable || error{
    NotInstalled,
    Conflict,
    InvalidRef,
    SnapshotRefused,
    StaleWorkspace,
    UnsupportedVersion,
    HostUnavailable,
    Unknown,
};

pub const Snapshot = struct {
    commit_id: []u8,
    change_id: []u8,
    operation_id: []u8,

    pub fn deinit(snapshot: *Snapshot, allocator: Allocator) void {
        allocator.free(snapshot.commit_id);
        allocator.free(snapshot.change_id);
        allocator.free(snapshot.operation_id);
        snapshot.* = undefined;
    }
};

pub const Runner = struct {
    context: ?*anyopaque,
    execute: *const fn (?*anyopaque, Allocator, std.Io, []const u8, []const []const u8, std.Io.Timeout) JjError!std.process.RunResult,
};

pub const RepositoryMutation = struct {
    context: ?*anyopaque,
    acquire: *const fn (?*anyopaque, std.Io, []const u8) JjError!Held,

    pub const Held = struct {
        context: ?*anyopaque,
        release: *const fn (?*anyopaque, std.Io) void,
    };
};

pub const RepositoryTrust = struct {
    context: ?*anyopaque,
    /// Confirms the checkout uses operator-managed configuration before invoking the executable.
    verify: *const fn (?*anyopaque, std.Io, []const u8) JjError!void,
};

pub const WorkspaceHost = struct {
    context: ?*anyopaque,
    /// Resolves, authorizes, and creates missing parent directories. Returns the owned lane path.
    prepare: *const fn (?*anyopaque, Allocator, std.Io, []const u8, []const u8) JjError![]u8,
    cleanupFailed: *const fn (?*anyopaque, JjError) void,
};

const config = [_][]const u8{
    "--no-pager",
    "--color=never",
    "--config=snapshot.max-new-file-size=0",
    "--config=signing.behavior=drop",
    "--config=signing.backends.gpg.program=/dev/null",
    "--config=signing.backends.gpgsm.program=/dev/null",
    "--config=signing.backends.ssh.program=/dev/null",
    "--config=fsmonitor.backend=none",
    "--config=snapshot.auto-update-stale=false",
};

pub const Cli = struct {
    io: std.Io,
    allocator: Allocator,
    executable: []const u8,
    repository: []const u8,
    runner: Runner,
    mutations: RepositoryMutation,
    trust: RepositoryTrust,
    workspace_host: ?WorkspaceHost = null,
    version_gate: std.Io.Mutex = .init,
    checked_version: bool = false,
    timeout: std.Io.Duration = .fromSeconds(30),

    pub fn snapshot(cli: *Cli) JjError!Snapshot {
        const lease = try cli.acquire(cli.repository);
        defer lease.release(lease.context, cli.io);
        const operation_id = try cli.currentOperation();
        errdefer cli.allocator.free(operation_id);
        const pin = try std.fmt.allocPrint(cli.allocator, "--at-op={s}", .{operation_id});
        defer cli.allocator.free(pin);
        const result = try cli.run(cli.repository, &.{
            "log", pin, "-r", "@", "--no-graph", "-T", "commit_id ++ \"\\n\" ++ change_id.short()",
        });
        defer cli.allocator.free(result);
        var fields = std.mem.splitScalar(u8, std.mem.trim(u8, result, "\r\n"), '\n');
        const commit_id = fields.next() orelse return error.Unknown;
        const change_id = fields.next() orelse return error.Unknown;
        if (fields.next() != null or !hex(commit_id) or !reverseHex(change_id)) return error.Unknown;
        const commit = try cli.allocator.dupe(u8, commit_id);
        errdefer cli.allocator.free(commit);
        const change = try cli.allocator.dupe(u8, change_id);
        return .{ .commit_id = commit, .change_id = change, .operation_id = operation_id };
    }

    pub fn status(cli: *Cli) JjError![]u8 {
        const lease = try cli.acquire(cli.repository);
        defer lease.release(lease.context, cli.io);
        return cli.run(cli.repository, &.{"status"});
    }

    pub fn diff(cli: *Cli, from: []const u8, to: []const u8) JjError![]u8 {
        if (!isRevision(from) or !isRevision(to)) return error.InvalidRef;
        const lease = try cli.acquire(cli.repository);
        defer lease.release(lease.context, cli.io);
        const operation = try cli.currentOperation();
        defer cli.allocator.free(operation);
        const pin = try std.fmt.allocPrint(cli.allocator, "--at-op={s}", .{operation});
        defer cli.allocator.free(pin);
        const args = [_][]const u8{ "diff", "--from", from, "--to", to, pin };
        const patch = try cli.run(cli.repository, &(args ++ .{"--git"}));
        defer cli.allocator.free(patch);
        const names = try cli.run(cli.repository, &(args ++ .{
            "--template", "json(source.path()) ++ \"\\n\" ++ json(target.path()) ++ \"\\n\"",
        }));
        defer cli.allocator.free(names);
        return patch_paths.normalize(cli.allocator, patch, names) catch |err| patchError(err);
    }

    pub fn restore(cli: *Cli, revision: []const u8) JjError!void {
        if (!isRevision(revision)) return error.InvalidRef;
        const lease = try cli.acquire(cli.repository);
        defer lease.release(lease.context, cli.io);
        return cli.runDiscard(cli.repository, &.{ "restore", "--from", revision });
    }

    pub fn workspaceForget(cli: *Cli, name: []const u8) JjError!void {
        if (!wellFormed(name)) return error.InvalidRef;
        const lease = try cli.acquire(cli.repository);
        defer lease.release(lease.context, cli.io);
        return cli.runDiscard(cli.repository, &.{ "workspace", "forget", "--", name });
    }

    pub fn workspaceAdd(cli: *Cli, name: []const u8, path: []const u8, revision: ?[]const u8) JjError!void {
        if (!wellFormed(name) or !wellFormed(path)) return error.InvalidRef;
        if (revision) |id| if (!isRevision(id)) return error.InvalidRef;
        const host = cli.workspace_host orelse return error.HostUnavailable;
        const lease = try cli.acquire(cli.repository);
        defer lease.release(lease.context, cli.io);
        const lane = try host.prepare(host.context, cli.allocator, cli.io, cli.repository, path);
        defer cli.allocator.free(lane);
        if (!wellFormed(lane) or !std.fs.path.isAbsolute(lane)) return error.InvalidRef;
        const flag = try std.fmt.allocPrint(cli.allocator, "--name={s}", .{name});
        defer cli.allocator.free(flag);
        const id = revision orelse return cli.runDiscard(cli.repository, &.{ "workspace", "add", flag, "--", lane });

        const pinned = try cli.resolveCommit(id);
        defer cli.allocator.free(pinned);
        const parents = try std.fmt.allocPrint(cli.allocator, "--revision=parents({s})", .{pinned});
        defer cli.allocator.free(parents);
        try cli.runDiscard(cli.repository, &.{ "workspace", "add", flag, parents, "--", lane });
        errdefer cli.cleanupWorkspace(host, name);
        return cli.runDiscard(lane, &.{ "restore", "--from", pinned });
    }

    pub fn revert(cli: *Cli, revision: []const u8) JjError!patch_paths.Paths {
        if (!isRevision(revision)) return error.InvalidRef;
        const lease = try cli.acquire(cli.repository);
        defer lease.release(lease.context, cli.io);
        const pinned = try cli.resolveCommit(revision);
        defer cli.allocator.free(pinned);
        const bytes = try cli.run(cli.repository, &.{ "diff", "-r", pinned, "--template", "json(target.path()) ++ \"\\n\"" });
        defer cli.allocator.free(bytes);
        var paths = patch_paths.decodePaths(cli.allocator, bytes) catch |err| return patchError(err);
        errdefer paths.deinit();
        try cli.runDiscard(cli.repository, &.{ "revert", "-r", pinned, "--insert-before", "@" });
        return paths;
    }

    /// `directory` is resolved by the caller's filesystem service before invoking the CLI.
    pub fn root(cli: *Cli, directory: []const u8) JjError![]u8 {
        const lease = try cli.acquire(directory);
        defer lease.release(lease.context, cli.io);
        const result = try cli.run(directory, &.{"root"});
        defer cli.allocator.free(result);
        const path = std.mem.trimEnd(u8, result, "\r\n");
        if (!std.fs.path.isAbsolute(path)) return error.Unknown;
        return cli.allocator.dupe(u8, path);
    }

    pub fn opRestore(cli: *Cli, id: []const u8) JjError!void {
        if (!hex(id)) return error.InvalidRef;
        const lease = try cli.acquire(cli.repository);
        defer lease.release(lease.context, cli.io);
        const template = "name ++ \" \" ++ if(target.current_working_copy(), \"@\", target.commit_id()) ++ \"\\n\"";
        const current = try cli.run(cli.repository, &.{ "workspace", "list", "-T", template });
        defer cli.allocator.free(current);
        const pin = try std.fmt.allocPrint(cli.allocator, "--at-op={s}", .{id});
        defer cli.allocator.free(pin);
        const prior = try cli.run(cli.repository, &.{ "workspace", "list", pin, "-T", template });
        defer cli.allocator.free(prior);
        if (!std.mem.eql(u8, current, prior)) return error.Conflict;
        return cli.runDiscard(cli.repository, &.{ "op", "restore", "--what=repo", id });
    }

    fn currentOperation(cli: *Cli) JjError![]u8 {
        const operation = try cli.run(cli.repository, &.{ "op", "log", "-n1", "--no-graph", "-T", "id" });
        defer cli.allocator.free(operation);
        const id = std.mem.trim(u8, operation, " \t\r\n");
        if (!hex(id)) return error.Unknown;
        return cli.allocator.dupe(u8, id);
    }

    fn resolveCommit(cli: *Cli, revision: []const u8) JjError![]u8 {
        const operation = try cli.currentOperation();
        defer cli.allocator.free(operation);
        const pin = try std.fmt.allocPrint(cli.allocator, "--at-op={s}", .{operation});
        defer cli.allocator.free(pin);
        const selector = try std.fmt.allocPrint(cli.allocator, "exactly({s}, 1)", .{revision});
        defer cli.allocator.free(selector);
        const bytes = try cli.run(cli.repository, &.{ "log", pin, "-r", selector, "--no-graph", "-T", "commit_id" });
        defer cli.allocator.free(bytes);
        const id = std.mem.trim(u8, bytes, " \t\r\n");
        if (!hex(id)) return error.Unknown;
        return std.fmt.allocPrint(cli.allocator, "exactly(commit_id({s}), 1)", .{id});
    }

    fn cleanupWorkspace(cli: *Cli, host: WorkspaceHost, name: []const u8) void {
        const previous = cli.io.swapCancelProtection(.blocked);
        defer _ = cli.io.swapCancelProtection(previous);
        cli.runDiscard(cli.repository, &.{ "workspace", "forget", "--", name }) catch |err| host.cleanupFailed(host.context, err);
    }

    fn acquire(cli: *Cli, directory: []const u8) JjError!RepositoryMutation.Held {
        if (!std.fs.path.isAbsolute(directory) or !std.fs.path.isAbsolute(cli.executable) or
            !wellFormed(directory) or !wellFormed(cli.executable)) return error.NotInstalled;
        return cli.mutations.acquire(cli.mutations.context, cli.io, directory);
    }

    fn runDiscard(cli: *Cli, directory: []const u8, args: []const []const u8) JjError!void {
        cli.allocator.free(try cli.run(directory, args));
    }

    fn run(cli: *Cli, directory: []const u8, args: []const []const u8) JjError![]u8 {
        try cli.trust.verify(cli.trust.context, cli.io, directory);
        try cli.checkVersion(directory);
        const argv = try std.mem.concat(cli.allocator, []const u8, &.{ &.{cli.executable}, &config, args });
        defer cli.allocator.free(argv);
        return cli.execute(directory, argv, cli.timeout);
    }

    fn checkVersion(cli: *Cli, directory: []const u8) JjError!void {
        try cli.version_gate.lock(cli.io);
        defer cli.version_gate.unlock(cli.io);
        if (cli.checked_version) return;
        const result = try cli.execute(directory, &.{ cli.executable, "--version" }, .fromSeconds(5));
        defer cli.allocator.free(result);
        const text = std.mem.trim(u8, result, " \t\r\n");
        if (!std.mem.startsWith(u8, text, "jj ")) return error.UnsupportedVersion;
        const version = std.SemanticVersion.parse(text[3..]) catch return error.UnsupportedVersion;
        if (version.order(minimum_version) == .lt) return error.UnsupportedVersion;
        cli.checked_version = true;
    }

    fn execute(cli: *Cli, directory: []const u8, argv: []const []const u8, duration: std.Io.Duration) JjError![]u8 {
        const result = try cli.runner.execute(cli.runner.context, cli.allocator, cli.io, directory, argv, .{
            .duration = .{ .raw = duration, .clock = .awake },
        });
        defer cli.allocator.free(result.stderr);
        errdefer cli.allocator.free(result.stdout);
        if (std.mem.indexOf(u8, result.stderr, "Refused to snapshot some files:") != null) return error.SnapshotRefused;
        if (!result.term.success()) return classify(result.stderr);
        return result.stdout;
    }
};

fn patchError(err: patch_paths.Error) JjError {
    return if (err == error.OutOfMemory) error.OutOfMemory else error.Unknown;
}

pub fn isRevision(value: []const u8) bool {
    return std.mem.eql(u8, value, "@") or std.mem.eql(u8, value, "@-") or hex(value) or reverseHex(value);
}

fn hex(value: []const u8) bool {
    if (value.len == 0) return false;
    for (value) |c| switch (c) {
        '0'...'9', 'a'...'f' => {},
        else => return false,
    };
    return true;
}

fn reverseHex(value: []const u8) bool {
    if (value.len == 0) return false;
    for (value) |c| if (c < 'k' or c > 'z') return false;
    return true;
}

fn wellFormed(value: []const u8) bool {
    return value.len > 0 and std.unicode.utf8ValidateSlice(value) and std.mem.indexOfScalar(u8, value, 0) == null;
}

fn classify(stderr: []const u8) JjError {
    if (std.ascii.findIgnoreCase(stderr, "working copy is stale") != null) return error.StaleWorkspace;
    const refs = [_][]const u8{ "revision not found", "failed to parse revset", "no operation id matching" };
    for (refs) |text| if (std.ascii.findIgnoreCase(stderr, text) != null) return error.InvalidRef;
    var lines = std.mem.splitScalar(u8, stderr, '\n');
    while (lines.next()) |line| {
        if ((std.ascii.startsWithIgnoreCase(line, "error:") or std.ascii.startsWithIgnoreCase(line, "caused by:")) and
            std.ascii.findIgnoreCase(line, "conflict") != null) return error.Conflict;
    }
    return error.Unknown;
}

test "Jujutsu selectors accept only recorded ID forms and working-copy shorthands" {
    try std.testing.expect(isRevision("@"));
    try std.testing.expect(isRevision("@-"));
    try std.testing.expect(isRevision("deadbeef"));
    try std.testing.expect(isRevision("kmux"));
    try std.testing.expect(!isRevision("all()"));
    try std.testing.expect(!isRevision("@ | root()"));
    try std.testing.expect(!isRevision("--repository"));
}

test "snapshot pins its read to the captured operation using only the injected runner" {
    const Harness = struct {
        calls: usize = 0,
        leases: usize = 0,

        fn verify(_: ?*anyopaque, _: std.Io, path: []const u8) JjError!void {
            if (!std.mem.eql(u8, path, "/repo")) return error.Unknown;
        }

        fn acquire(context: ?*anyopaque, _: std.Io, _: []const u8) JjError!RepositoryMutation.Held {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            self.leases += 1;
            return .{ .context = self, .release = release };
        }

        fn release(context: ?*anyopaque, _: std.Io) void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            self.leases -= 1;
        }

        fn execute(
            context: ?*anyopaque,
            allocator: Allocator,
            _: std.Io,
            _: []const u8,
            argv: []const []const u8,
            _: std.Io.Timeout,
        ) JjError!std.process.RunResult {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            defer self.calls += 1;
            if (self.leases != 1 or !std.mem.eql(u8, argv[0], "/bin/jj")) return error.Unknown;
            const output = switch (self.calls) {
                0 => if (contains(argv, "--version")) "jj 0.42.0\n" else return error.Unknown,
                1 => if (contains(argv, "op") and contains(argv, "id")) "deadcafe\n" else return error.Unknown,
                2 => if (contains(argv, "--at-op=deadcafe")) "0123abcd\nklmx" else return error.Unknown,
                else => return error.Unknown,
            };
            const stdout = try allocator.dupe(u8, output);
            errdefer allocator.free(stdout);
            return .{ .stdout = stdout, .stderr = try allocator.alloc(u8, 0), .term = .{ .exited = 0 } };
        }

        fn contains(argv: []const []const u8, arg: []const u8) bool {
            for (argv) |value| if (std.mem.eql(u8, value, arg)) return true;
            return false;
        }
    };
    const allocator = std.testing.allocator;
    var harness: Harness = .{};
    var cli: Cli = .{
        .allocator = allocator,
        .io = std.testing.io,
        .executable = "/bin/jj",
        .repository = "/repo",
        .runner = .{ .context = &harness, .execute = Harness.execute },
        .mutations = .{ .context = &harness, .acquire = Harness.acquire },
        .trust = .{ .context = null, .verify = Harness.verify },
    };
    var snapshot = try cli.snapshot();
    defer snapshot.deinit(allocator);
    try std.testing.expectEqualStrings("0123abcd", snapshot.commit_id);
    try std.testing.expectEqualStrings("klmx", snapshot.change_id);
    try std.testing.expectEqualStrings("deadcafe", snapshot.operation_id);
    try std.testing.expectEqual(@as(usize, 3), harness.calls);
    try std.testing.expectEqual(@as(usize, 0), harness.leases);
}
