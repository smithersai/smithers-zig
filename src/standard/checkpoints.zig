//! Durable workspace snapshots and cancellation-protected checkout leases.
const std = @import("std");
const failures = @import("error.zig");
const paths = @import("paths.zig");
const relocation = @import("relocate.zig");

const Allocator = std.mem.Allocator;
const Error = failures.StdError;

pub const base_id = "base";
pub const capture_base = "refs/flows/capture-base";
pub const config_section = "flows-checkpoint";
pub const scratch_directory = ".flows-checkpoints";
pub const tag = "@smthrs/std/Checkpoints";

pub const Snapshot = struct {
    id: []const u8,
    ref: ObjectName,

    pub const tag = "@smthrs/std/Checkpoints/Snapshot";

    pub fn deinit(snapshot: *Snapshot, allocator: Allocator) void {
        allocator.free(snapshot.id);
        snapshot.* = undefined;
    }

    pub fn jsonStringify(snapshot: Snapshot, stream: anytype) !void {
        try stream.write(.{ .id = snapshot.id, .ref = snapshot.ref.text() });
    }
};

pub const Materialized = struct {
    id: []const u8,
    host: []const u8,
    guest: []const u8,
    root: []const u8,
    guest_root: []const u8,
};

pub const ObjectName = union(enum) {
    sha1: [40]u8,
    sha256: [64]u8,

    pub fn parse(commit: []const u8) Error!ObjectName {
        if (commit.len != 40 and commit.len != 64) return error.InvalidInput;
        for (commit) |byte| switch (byte) {
            '0'...'9', 'a'...'f' => {},
            else => return error.InvalidInput,
        };
        return if (commit.len == 40) .{ .sha1 = commit[0..40].* } else .{ .sha256 = commit[0..64].* };
    }

    pub fn text(object: *const ObjectName) []const u8 {
        return switch (object.*) {
            inline else => |*bytes| bytes,
        };
    }
};

pub const Checkpoints = struct {
    context: ?*anyopaque,
    io: std.Io,
    vtable: *const VTable,
    observer: ?CleanupObserver = null,

    pub const VTable = struct {
        capture: *const fn (?*anyopaque, Allocator, std.Io, []const u8) Error!ObjectName,
        prepare: *const fn (?*anyopaque, Allocator, std.Io, []const u8) Error!Lease,
    };

    pub const CleanupObserver = struct {
        context: ?*anyopaque,
        warn: *const fn (?*anyopaque, Materialized, Error) void,
    };

    pub fn noop(io: std.Io) Checkpoints {
        return .{
            .context = null,
            .io = io,
            .vtable = &.{ .capture = unavailableCapture, .prepare = unavailablePrepare },
        };
    }

    pub fn capture(service: Checkpoints, allocator: Allocator, id: []const u8) Error!Snapshot {
        const owned = try allocator.dupe(u8, id);
        errdefer allocator.free(owned);
        var arena = std.heap.ArenaAllocator.init(allocator);
        defer arena.deinit();
        return .{ .id = owned, .ref = try service.vtable.capture(service.context, arena.allocator(), service.io, id) };
    }

    /// Paths are valid until the callback returns. Providers report cleanup
    /// failure to the host while preserving the exact callback outcome.
    pub fn materialize(
        service: Checkpoints,
        allocator: Allocator,
        id: []const u8,
        context: anytype,
        comptime T: type,
        comptime use: fn (@TypeOf(context), std.Io, Materialized) anyerror!T,
    ) anyerror!T {
        var arena = std.heap.ArenaAllocator.init(allocator);
        defer arena.deinit();
        const io = service.io;
        const lease = try service.vtable.prepare(service.context, arena.allocator(), io, id);
        {
            const protection = io.swapCancelProtection(.blocked);
            defer _ = io.swapCancelProtection(protection);
            try lease.reserve(lease.context, io);
        }
        defer {
            const protection = io.swapCancelProtection(.blocked);
            defer _ = io.swapCancelProtection(protection);
            lease.remove(lease.context, io) catch |failure| {
                if (service.observer) |observer| {
                    observer.warn(observer.context, lease.paths, failure);
                } else {
                    std.log.warn("could not remove scratch checkpoint {s}: {s}", .{
                        lease.paths.id,
                        @errorName(failure),
                    });
                }
            };
        }
        try lease.checkout(lease.context, arena.allocator(), io);
        return use(context, io, lease.paths);
    }

    fn unavailableCapture(_: ?*anyopaque, _: Allocator, _: std.Io, _: []const u8) Error!ObjectName {
        return error.ProviderUnavailable;
    }

    fn unavailablePrepare(_: ?*anyopaque, _: Allocator, _: std.Io, _: []const u8) Error!Lease {
        return error.ProviderUnavailable;
    }

    pub const precheck = relocation.precheck;
    pub const relocate = relocation.relocate;
};

pub const Lease = struct {
    context: *anyopaque,
    paths: Materialized,
    /// Atomically claim an unused, trusted scratch path. Failure leaves other
    /// owners' leases intact and creates no cleanup obligation.
    reserve: *const fn (*anyopaque, std.Io) Error!void,
    checkout: *const fn (*anyopaque, Allocator, std.Io) Error!void,
    remove: *const fn (*anyopaque, std.Io) Error!void,
};

pub const Repository = struct {
    toplevel: []const u8,
    common: []const u8,
    index: []const u8,
    format: enum { sha1, sha256 },
    // A provider can supply filesystem identity to detect replacement at
    // identical paths. The same provider must supply it consistently.
    identity: []const u8 = "",

    fn eql(repo: Repository, current: Repository) bool {
        return repo.format == current.format and
            std.mem.eql(u8, repo.toplevel, current.toplevel) and
            std.mem.eql(u8, repo.common, current.common) and
            std.mem.eql(u8, repo.index, current.index) and
            std.mem.eql(u8, repo.identity, current.identity);
    }
};

/// Low-level repository capability. Providers use literal object IDs and
/// trusted, isolated shadow repository/index operations for captures and
/// checkouts. Config operations access only the bound repository's local data.
pub const GitWorktree = struct {
    context: *anyopaque,
    open: *const fn (*anyopaque, Allocator, std.Io, []const u8) Error!Repository,
    resolve_commit: *const fn (*anyopaque, Allocator, std.Io, Repository, []const u8) Error!?[]const u8,
    capture_tree: *const fn (*anyopaque, Allocator, std.Io, Repository, ObjectName, []const u8) Error!?[]const u8,
    read_config: *const fn (*anyopaque, Allocator, std.Io, Repository, []const u8) Error!?[]const u8,
    write_config: *const fn (*anyopaque, Allocator, std.Io, Repository, []const u8, ObjectName) Error!void,
    reserve: *const fn (*anyopaque, std.Io, Repository, []const u8) Error!void,
    checkout: *const fn (*anyopaque, Allocator, std.Io, Repository, []const u8, ObjectName) Error!void,
    remove: *const fn (*anyopaque, std.Io, Repository, []const u8) Error!void,
};

pub const GitOptions = struct {
    root: []const u8,
    guest_root: ?[]const u8 = null,
    base_ref: ?[]const u8 = null,
    observer: ?Checkpoints.CleanupObserver = null,
};

pub const GitStore = struct {
    arena: std.heap.ArenaAllocator,
    io: std.Io,
    repo: Error!Repository,
    worktree: GitWorktree,
    options: GitOptions,

    pub fn init(allocator: Allocator, io: std.Io, worktree: GitWorktree, options: GitOptions) Error!GitStore {
        var arena = std.heap.ArenaAllocator.init(allocator);
        errdefer arena.deinit();
        const gpa = arena.allocator();
        const root = try copyRoot(gpa, options.root);
        const guest = if (options.guest_root) |path| try copyRoot(gpa, path) else root;
        const repo = worktree.open(worktree.context, gpa, io, root);
        if (repo) |_| {} else |failure| {
            switch (failure) {
                error.OutOfMemory, error.Canceled => return failure,
                else => {},
            }
        }
        const base_ref = if (options.base_ref) |ref| try gpa.dupe(u8, ref) else null;
        return .{
            .arena = arena,
            .io = io,
            .repo = repo,
            .worktree = worktree,
            .options = .{
                .root = root,
                .guest_root = guest,
                .base_ref = base_ref,
                .observer = options.observer,
            },
        };
    }

    pub fn deinit(store: *GitStore) void {
        store.arena.deinit();
        store.* = undefined;
    }

    pub fn service(store: *GitStore) Checkpoints {
        return .{
            .context = store,
            .io = store.io,
            .vtable = &.{ .capture = captureTree, .prepare = prepare },
            .observer = store.options.observer,
        };
    }

    fn captureTree(ptr: ?*anyopaque, allocator: Allocator, io: std.Io, id: []const u8) Error!ObjectName {
        const store: *GitStore = @ptrCast(@alignCast(ptr orelse return error.ProviderUnavailable));
        try validateId(id);
        const repo = try store.current(allocator, io);
        const head = try store.resolve(allocator, io, repo, &.{"HEAD"});
        const worktree = store.worktree;
        const value = try worktree.capture_tree(worktree.context, allocator, io, repo, head, id);
        const recorded = std.mem.trim(u8, value orelse "", " \t\r\n");
        const commit = if (recorded.len == 0) head else try ObjectName.parse(recorded);
        const key = try std.fmt.allocPrint(allocator, "{s}.{s}", .{ config_section, id });
        try worktree.write_config(worktree.context, allocator, io, repo, key, commit);
        return commit;
    }

    fn prepare(ptr: ?*anyopaque, allocator: Allocator, io: std.Io, id: []const u8) Error!Lease {
        const store: *GitStore = @ptrCast(@alignCast(ptr orelse return error.ProviderUnavailable));
        try validateId(id);
        const repo = try store.current(allocator, io);
        const commit = try store.commitOf(allocator, io, repo, id);

        // Atomic reservation remains the authority for uniqueness.
        var random: [16]u8 = undefined;
        io.random(&random);
        const suffix = std.fmt.bytesToHex(random, .lower);
        const name = try std.fmt.allocPrint(allocator, "{s}/{s}-{s}", .{ scratch_directory, id, &suffix });
        const root = store.options.root;
        const guest_root = store.options.guest_root orelse root;
        const host = try paths.join(allocator, root, name);
        const guest = if (std.mem.eql(u8, root, guest_root)) host else try paths.join(allocator, guest_root, name);
        const lease = try allocator.create(GitLease);
        lease.* = .{ .worktree = store.worktree, .repo = repo, .commit = commit, .path = host };
        return .{
            .context = lease,
            .paths = .{ .id = id, .host = host, .guest = guest, .root = root, .guest_root = guest_root },
            .reserve = GitLease.reserve,
            .checkout = GitLease.checkout,
            .remove = GitLease.remove,
        };
    }

    fn current(store: *const GitStore, allocator: Allocator, io: std.Io) Error!Repository {
        const bound = try store.repo;
        const worktree = store.worktree;
        const repo = try worktree.open(worktree.context, allocator, io, store.options.root);
        if (!bound.eql(repo)) return error.PermissionDenied;
        return repo;
    }

    fn resolve(
        store: *const GitStore,
        allocator: Allocator,
        io: std.Io,
        repo: Repository,
        refs: []const []const u8,
    ) Error!ObjectName {
        const worktree = store.worktree;
        for (refs) |ref| {
            const found = try worktree.resolve_commit(worktree.context, allocator, io, repo, ref);
            if (found) |raw| return parsePrinted(raw);
        }
        return error.NotFound;
    }

    fn commitOf(
        store: *const GitStore,
        allocator: Allocator,
        io: std.Io,
        repo: Repository,
        id: []const u8,
    ) Error!ObjectName {
        if (std.mem.eql(u8, id, base_id)) {
            if (store.options.base_ref) |ref| return store.resolve(allocator, io, repo, &.{ref});
            return store.resolve(allocator, io, repo, &.{ capture_base, "HEAD" });
        }
        const worktree = store.worktree;
        const key = try std.fmt.allocPrint(allocator, "{s}.{s}", .{ config_section, id });
        const raw = try worktree.read_config(worktree.context, allocator, io, repo, key) orelse return error.NotFound;
        if (std.mem.trim(u8, raw, " \t\r\n").len == 0) return error.NotFound;
        return parsePrinted(raw);
    }
};

const GitLease = struct {
    worktree: GitWorktree,
    repo: Repository,
    commit: ObjectName,
    path: []const u8,

    fn reserve(ptr: *anyopaque, io: std.Io) Error!void {
        const lease: *const GitLease = @ptrCast(@alignCast(ptr));
        return lease.worktree.reserve(lease.worktree.context, io, lease.repo, lease.path);
    }

    fn checkout(ptr: *anyopaque, allocator: Allocator, io: std.Io) Error!void {
        const lease: *const GitLease = @ptrCast(@alignCast(ptr));
        return lease.worktree.checkout(lease.worktree.context, allocator, io, lease.repo, lease.path, lease.commit);
    }

    fn remove(ptr: *anyopaque, io: std.Io) Error!void {
        const lease: *const GitLease = @ptrCast(@alignCast(ptr));
        return lease.worktree.remove(lease.worktree.context, io, lease.repo, lease.path);
    }
};

fn copyRoot(allocator: Allocator, root: []const u8) Error![]const u8 {
    if (!paths.validRoot(root)) return error.InvalidInput;
    return allocator.dupe(u8, paths.trimRoot(root));
}

pub fn validateId(id: []const u8) Error!void {
    if (id.len == 0 or !std.ascii.isAlphanumeric(id[0])) return error.InvalidInput;
    for (id[1..]) |byte| {
        if (!std.ascii.isAlphanumeric(byte) and byte != '-') return error.InvalidInput;
    }
}

fn parsePrinted(raw: []const u8) Error!ObjectName {
    return ObjectName.parse(std.mem.trim(u8, raw, " \t\r\n"));
}
