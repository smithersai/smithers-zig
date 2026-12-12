//! Read-only restoration of a verified execution source closure and its links.
const std = @import("std");
const artifact = @import("../artifacts/store.zig");
const descriptor = @import("descriptor.zig");
const snapshot = @import("execution_snapshot.zig");
const model = @import("execution_snapshot_publish_model.zig");

const Allocator = std.mem.Allocator;
pub const Error = snapshot.Error;
pub const ExecutionSnapshotError = snapshot.ExecutionSnapshotError;
pub const Limits = model.Limits;
pub const Link = model.Link;
pub const Module = model.Module;
pub const Validator = model.Validator;

pub const Restored = struct {
    arena: std.heap.ArenaAllocator,
    execution: [64]u8,
    manifest: artifact.Digest,
    descriptor: descriptor.Descriptor,
    entry: []const u8,
    bytes: []const u8,
    modules: []const Module,

    pub fn deinit(restored: *Restored) void {
        restored.arena.deinit();
        restored.* = undefined;
    }
};

pub const Result = union(enum) { ok: Restored, failure: ExecutionSnapshotError };

pub const Restorer = struct {
    /// Pins the authorized index directory and supplies bounded artifact I/O.
    reader: snapshot.Reader,
    lockfiles: snapshot.Lockfiles,
    validator: Validator,
    /// Limits on expansion after manifest admission by the Reader.
    closure_limits: Limits = .{},

    /// Ownership transfers only after every referenced module and its compiled
    /// representation have been verified. Entry bytes borrow the entry module.
    pub fn restore(restorer: Restorer, allocator: Allocator, requested: []const u8) Error!Result {
        var arena: std.heap.ArenaAllocator = .init(allocator);
        var transferred = false;
        defer if (!transferred) arena.deinit();
        const scratch = arena.allocator();
        const reference = try restorer.reader.readManifest(scratch, requested);
        const manifest = switch (reference) {
            .ok => |verified| verified,
            .failure => |failure| return .{ .failure = failure },
        };
        const io = restorer.reader.runtime.io;
        const lockfiles = restorer.lockfiles;
        const measured = lockfiles.measure(lockfiles.context, allocator, io) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |precise| return precise,
            else => return .{ .failure = .{ .code = .corrupt, .message = "Cannot read execution snapshot", .cause = err } },
        };
        if (!std.mem.eql(u8, &measured, manifest.lockfiles)) return .{ .failure = .{
            .code = .lockfile_changed,
            .message = "Project lockfiles changed after admission",
        } };
        const confirmed = model.loadVerified(
            scratch,
            restorer.reader.store,
            restorer.reader.runtime,
            restorer.reader.digest,
            manifest.execution[0..64].*,
            manifest.descriptor,
            manifest.wire,
            restorer.closure_limits,
        ) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |precise| return precise,
            else => return .{ .failure = reconstructionFailure(err) },
        };
        const validator = restorer.validator;
        validator.verify(validator.context, scratch, io, confirmed.descriptor, confirmed.entry, confirmed.modules) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |precise| return precise,
            error.CompilationChanged => return .{ .failure = reconstructionFailure(err) },
            else => return .{ .failure = .{ .code = .corrupt, .message = "Cannot verify source compilation", .cause = err } },
        };
        try io.checkCancel();
        transferred = true;
        return .{ .ok = .{
            .arena = arena,
            .execution = confirmed.execution,
            .manifest = manifest.address,
            .descriptor = confirmed.descriptor,
            .entry = confirmed.entry,
            .bytes = confirmed.modules[confirmed.entry_index].bytes,
            .modules = confirmed.modules,
        } };
    }
};

fn reconstructionFailure(err: anyerror) ExecutionSnapshotError {
    return .{
        .code = if (err == error.ArtifactMissing) .missing else .corrupt,
        .message = switch (err) {
            error.EntryDigestChanged => "Execution entry digest differs",
            error.HelperDigestChanged => "Execution helper digest differs",
            error.InvalidClosureSize => "Execution closure size differs",
            error.IncompleteClosure => "Incomplete execution closure",
            error.CompilationChanged => "Execution source compilation or static links differ",
            error.DescriptorIdentityChanged => "Execution snapshot descriptor identity differs",
            else => "Cannot restore execution closure",
        },
        .cause = err,
    };
}

test {
    _ = @import("execution_snapshot_restore_conformance.zig");
}
