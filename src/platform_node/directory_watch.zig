//! Scoped change hints for caller-attested isolated volume roots.
const std = @import("std");
const capability = @import("../capability.zig");
const kernel = @import("../kernel.zig");
const filesystem = @import("filesystem.zig");
const guarded = @import("guarded.zig");
const metadata = @import("metadata.zig");
const events = @import("directory_watch_events.zig");
const backend = @import("directory_watch_linux.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;

pub const Error = kernel.HostError || error{WatchUnavailable};
const CheckError = Error || error{WatchInvalidated};

pub const Event = events.Event;
pub const Batch = events.Batch;
pub const Loss = events.Loss;
pub const Result = events.Result;

pub const Options = struct {
    recursive: bool = false,
};

pub const Attestation = struct {
    context: ?*anyopaque,
    /// The caller attests a separately enforced, isolated volume covering
    /// this exact held root. The native observer cannot attest topology.
    check: *const fn (?*anyopaque, Allocator, Io, []const u8, Dir, metadata.Identity) kernel.HostError!void,
};

/// One serialized pull scope. Events are change hints; the kernel may
/// coalesce them. After loss, rescan with the guarded filesystem and reopen.
pub const Watch = struct {
    host: guarded.GuardedFileSystem,
    attestation: Attestation,
    target: ?kernel.Target,
    expected: metadata.Identity,
    mark: ?backend.Mark = null,
    pending_loss: ?Loss = null,

    /// Only the configured volume root is watched, with immediate entries.
    /// Returning from open confirms both authorization and registration.
    pub fn open(host: guarded.GuardedFileSystem, allocator: Allocator, io: Io, attestation: Attestation, options: Options) Error!Watch {
        if (comptime !backend.supported) return error.WatchUnavailable;
        if (options.recursive) return error.WatchUnavailable;
        try authorize(host, allocator, io, host.root.rootPath());
        const root = try host.root.resolveForRead(allocator, io, host.root.rootPath());
        errdefer root.release(root.context, io);
        const held = try filesystem.pinnedDirectory(root);
        const expected = try describe(host, io, held);
        var watch: Watch = .{ .host = host, .attestation = attestation, .target = root, .expected = expected };
        const verified = watch.check(allocator, io) catch |err| return initialError(err);
        const mark = try backend.register(io, verified, expected);
        errdefer mark.stream.close(io);
        _ = watch.check(allocator, io) catch |err| return initialError(err);
        watch.mark = mark;
        return watch;
    }

    /// Owns the returned batch. Loss is reported once and closes the scope.
    pub fn next(watch: *Watch, allocator: Allocator, io: Io, timeout: Io.Timeout) Error!Result {
        if (watch.pending_loss) |reason| {
            watch.pending_loss = null;
            return .{ .lost = reason };
        }
        const mark = watch.mark orelse return .closed;
        errdefer watch.release(io);

        _ = watch.check(allocator, io) catch |err| return watch.onCheckError(io, err);
        const ready = backend.wait(io, mark.stream, timeout) catch |err| return watch.onBackendError(io, err);
        if (!ready) {
            _ = watch.check(allocator, io) catch |err| return watch.onCheckError(io, err);
            return .pending;
        }

        var buffer: [backend.read_bytes]u8 = undefined;
        const length = backend.read(io, mark.stream, &buffer) catch |err| return watch.onBackendError(io, err);
        var result: Result = if (length) |count|
            events.decode(allocator, buffer[0..count], mark.id) catch |err| {
                // The kernel frame was consumed, so retrying the pull cannot
                // deliver it. Surface that discontinuity on the next call.
                watch.pending_loss = .discarded_batch;
                return err;
            }
        else
            .pending;
        var transfer = false;
        defer if (!transfer and result == .events) result.events.deinit();
        _ = watch.check(allocator, io) catch |err| return watch.onCheckError(io, err);
        if (result == .lost) return watch.lose(io, result.lost);
        transfer = true;
        return result;
    }

    pub fn close(watch: *Watch, io: Io) void {
        watch.pending_loss = null;
        watch.release(io);
    }

    fn release(watch: *Watch, io: Io) void {
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        if (watch.mark) |mark| mark.stream.close(io);
        watch.mark = null;
        if (watch.target) |target| target.release(target.context, io);
        watch.target = null;
    }

    fn check(watch: Watch, allocator: Allocator, io: Io) CheckError!Dir {
        const target = watch.target orelse return error.WatchInvalidated;
        try authorize(watch.host, allocator, io, target.resource);
        const held = try watch.verifyRoot(allocator, io, target);
        try watch.attestation.check(watch.attestation.context, allocator, io, target.resource, held, watch.expected);
        return watch.verifyRoot(allocator, io, target);
    }

    fn verifyRoot(watch: Watch, allocator: Allocator, io: Io, target: kernel.Target) CheckError!Dir {
        const held = watch.host.root.directoryForSync(allocator, io, target) catch |err| return identityError(err);
        const named = watch.host.root.reopenConfiguredRoot(io) catch |err| return identityError(err);
        defer named.close(io);
        const configured = watch.host.root.root;
        const held_identity = describe(watch.host, io, held) catch |err| return identityError(err);
        const named_identity = describe(watch.host, io, named) catch |err| return identityError(err);
        const configured_identity = describe(watch.host, io, configured) catch |err| return identityError(err);
        if (!std.meta.eql(held_identity, watch.expected) or !std.meta.eql(named_identity, watch.expected) or
            !std.meta.eql(configured_identity, watch.expected)) return error.WatchInvalidated;
        return held;
    }

    fn lose(watch: *Watch, io: Io, reason: Loss) Result {
        watch.close(io);
        return .{ .lost = reason };
    }

    fn onCheckError(watch: *Watch, io: Io, err: CheckError) Error!Result {
        return switch (err) {
            error.WatchInvalidated => watch.lose(io, .invalidated),
            inline else => |checked| checked,
        };
    }

    fn onBackendError(watch: *Watch, io: Io, err: Error) Error!Result {
        if (err == error.Canceled) return err;
        return watch.lose(io, .backend_failure);
    }
};

fn initialError(err: CheckError) Error {
    return switch (err) {
        error.WatchInvalidated => error.PermissionDenied,
        inline else => |checked| checked,
    };
}

fn identityError(err: kernel.HostError) CheckError {
    return switch (err) {
        error.PermissionDenied, error.InvalidResource, error.HostUnavailable => error.WatchInvalidated,
        else => err,
    };
}

fn authorize(host: guarded.GuardedFileSystem, allocator: Allocator, io: Io, resource: []const u8) kernel.HostError!void {
    const claim = capability.Capability.init(.@"fs:read", resource) catch return error.InvalidResource;
    if (!host.ceiling.allows(claim)) return error.PermissionDenied;
    return host.grants.check(host.grants.context, allocator, io, claim, .null);
}

fn describe(host: guarded.GuardedFileSystem, io: Io, dir: Dir) kernel.HostError!metadata.Identity {
    const probe = host.probe;
    const info = (try probe.stat(probe.context, io, dir, ".")) orelse return error.InvalidResource;
    if (info.kind != .directory) return error.InvalidResource;
    return info.identity;
}
