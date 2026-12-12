//! Read-only comparison of authenticated receipts with current file digests.
const std = @import("std");
const checkpoint = @import("mutation_checkpoint.zig");
const crypto = @import("../crypto.zig");
const filesystem = @import("filesystem.zig");
const guarded = @import("guarded.zig");
const metadata = @import("metadata.zig");
const publication = @import("publication.zig");
const Base = @import("mutation_batch.zig").Base;

const Allocator = std.mem.Allocator;
const Io = std.Io;

pub const Error = checkpoint.Error || guarded.Error || error{ ChangedDuringRead, ReadLimit };

pub const Reader = struct {
    context: ?*anyopaque,
    /// Verify the current read binding. Receipt data is never its authority.
    check: *const fn (?*anyopaque, Allocator, Io, checkpoint.Scope) Error!void,
    /// Compute a currently authorized digest. A null answer is unobserved.
    read: *const fn (?*anyopaque, Allocator, Io, checkpoint.Scope, []const u8) Error!?Base,
};

pub const Fact = enum { durable_prefix, preflight_refusal, unresolved };
pub const Match = enum { preimage, postimage, both, other, unobserved };

pub const Entry = struct {
    path: []const u8,
    recorded: Fact,
    live: Match,
    observed: ?Base,
};

pub const Report = struct {
    arena: std.heap.ArenaAllocator,
    entries: []const Entry,

    pub fn deinit(report: *Report) void {
        report.arena.deinit();
        report.* = undefined;
    }
};

/// Receipt and current digest answer different questions. Equal bytes never
/// turn an unresolved receipt into a proved write or a new read authority.
pub fn observe(allocator: Allocator, io: Io, intent: checkpoint.Intent, saved: checkpoint.Checkpoint, reader: Reader) Error!Report {
    try saved.verify(allocator, intent);
    try io.checkCancel();
    try reader.check(reader.context, allocator, io, intent.scope);
    var report: Report = .{ .arena = .init(allocator), .entries = &.{} };
    errdefer report.deinit();
    const arena = report.arena.allocator();
    const entries = try arena.alloc(Entry, intent.changes.len);
    for (intent.changes, entries, 0..) |expected, *entry, index| {
        try io.checkCancel();
        const observed = try reader.read(reader.context, allocator, io, intent.scope, expected.path);
        entry.* = .{
            .path = try arena.dupe(u8, expected.path),
            .recorded = if (index < saved.writes.len) .durable_prefix else switch (saved.state) {
                .stale_preflight, .moved_off_preflight, .refused_preflight => .preflight_refusal,
                else => .unresolved,
            },
            .live = compare(expected, observed),
            .observed = observed,
        };
    }
    try reader.check(reader.context, allocator, io, intent.scope);
    report.entries = entries;
    return report;
}

fn compare(expected: checkpoint.Expected, observed: ?Base) Match {
    const actual = observed orelse return .unobserved;
    const before = expected.before.matches(actual);
    const after = expected.after.matches(actual);
    if (before and after) return .both;
    if (before) return .preimage;
    if (after) return .postimage;
    return .other;
}

/// Native read-only adapter. The authenticated caller supplies the scope,
/// and the existing guarded FS checks fs:read on each current path.
pub const LocalReader = struct {
    host: guarded.GuardedFileSystem,
    scope: checkpoint.Scope,

    pub fn reader(local: *LocalReader) Reader {
        return .{ .context = local, .check = check, .read = read };
    }

    fn from(context: ?*anyopaque) Error!*const LocalReader {
        return @ptrCast(@alignCast(context orelse return error.PermissionDenied));
    }

    fn check(context: ?*anyopaque, allocator: Allocator, io: Io, scope: checkpoint.Scope) Error!void {
        try io.checkCancel();
        const local = try from(context);
        if (!std.meta.eql(local.scope, scope)) return error.PermissionDenied;
        const root = local.host.root;
        try root.checkRoot(allocator, io);
        const named = try root.reopenConfiguredRoot(io);
        defer named.close(io);
        const probe = local.host.probe;
        const original = (try probe.stat(probe.context, io, root.root, ".")) orelse return error.ChangedDuringRead;
        const current = (try probe.stat(probe.context, io, named, ".")) orelse return error.ChangedDuringRead;
        if (original.kind != .directory or current.kind != .directory or !std.meta.eql(original.identity, scope.root) or
            !std.meta.eql(current.identity, scope.root)) return error.ChangedDuringRead;
    }

    fn read(context: ?*anyopaque, allocator: Allocator, io: Io, scope: checkpoint.Scope, relative: []const u8) Error!?Base {
        const local = try from(context);
        if (!checkpoint.validPath(relative)) return error.InvalidIntent;
        try check(context, allocator, io, scope);
        const root = local.host.root;
        const path = try std.fs.path.join(allocator, &.{ root.rootPath(), relative });
        defer allocator.free(path);
        const earlier = local.host.stat(allocator, io, path) catch |err| switch (err) {
            error.NotFound => {
                try check(context, allocator, io, scope);
                return Base.absent;
            },
            else => return err,
        };
        if (earlier.kind != .file or earlier.nlink != 1 or earlier.identity.device != scope.root.device) return error.PermissionDenied;
        const limit = root.options.max_file_bytes;
        if (earlier.size > limit) return null;
        const target = try root.resolveForRead(allocator, io, path);
        defer target.release(target.context, io);
        if (!std.mem.eql(u8, target.resource, path)) return error.PermissionDenied;
        const file = try filesystem.pinnedFile(target);
        if (!sameVersion(earlier, try metadata.describeFile(io, file))) return error.ChangedDuringRead;

        var sha: crypto.Sha256State = .{};
        var buffer: [8192]u8 = undefined;
        while (true) {
            const available = limit - @as(usize, @intCast(sha.bytes));
            const n = file.readPositional(io, &.{buffer[0..@min(available +| 1, buffer.len)]}, sha.bytes) catch |err| return publication.ioError(err);
            if (n > available) return error.ReadLimit;
            if (n == 0) break;
            sha.update(buffer[0..n]) catch return error.ReadLimit;
        }
        if (!sameVersion(earlier, try metadata.describeFile(io, file))) return error.ChangedDuringRead;
        const later = local.host.stat(allocator, io, path) catch |err| switch (err) {
            error.NotFound => return error.ChangedDuringRead,
            else => return err,
        };
        if (!sameVersion(earlier, later)) return error.ChangedDuringRead;
        try check(context, allocator, io, scope);
        return .{ .sha256 = sha.finish() };
    }
};

fn sameVersion(first: metadata.Info, second: metadata.Info) bool {
    return std.meta.eql(first.identity, second.identity) and first.kind == second.kind and first.nlink == second.nlink and
        first.size == second.size and first.ctime_ns == second.ctime_ns and first.mtime_ns == second.mtime_ns;
}
