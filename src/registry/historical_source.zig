//! Name-based registry reads with explicitly authorized approved source restoration.
const std = @import("std");
const registry = @import("../registry.zig");
const crypto = @import("../crypto.zig");
const restore = @import("execution_snapshot_restore.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
pub const Error = registry.RegistryError;

pub const Failure = struct {
    code: Error,
    live_verification: ?Error = null,
    snapshot: ?restore.ExecutionSnapshotError = null,
};

pub const Result = union(enum) { ok: Source, failure: Failure };

pub const Archive = struct {
    context: ?*anyopaque,
    /// Authorize the exact approved pair before index or CAS access. The host
    /// supplies the pinned index, artifact scope, live lockfile authority and
    /// static validator. A name or address alone supplies no authority.
    authorize: *const fn (?*anyopaque, Allocator, Io, []const u8, [64]u8) Error!?restore.Restorer,
};

/// Owns the single source selection. All returned slices and descriptor views
/// expire on deinit. Archived paths are metadata, and consumers should use
/// the verified closure to load archived modules.
pub const Source = union(enum) {
    live: struct { allocator: Allocator, view: registry.View, selected: *const registry.Descriptor, body: registry.Body },
    archived: restore.Restored,

    pub fn descriptor(source: *const Source) *const registry.Descriptor {
        return switch (source.*) {
            .live => |value| value.selected,
            .archived => |*value| &value.descriptor,
        };
    }

    pub fn bytes(source: *const Source) []const u8 {
        return switch (source.*) {
            .live => |value| value.body.bytes,
            .archived => |value| value.bytes,
        };
    }

    pub fn closure(source: *const Source) ?*const restore.Restored {
        return switch (source.*) {
            .live => null,
            .archived => |*value| value,
        };
    }

    pub fn deinit(source: *Source) void {
        switch (source.*) {
            .live => |*value| {
                value.body.deinit(value.allocator);
                value.view.deinit();
            },
            .archived => |*value| value.deinit(),
        }
        source.* = undefined;
    }
};

pub const Reader = struct {
    registry: *registry.Registry,
    archive: ?Archive = null,

    pub fn load(reader: Reader, allocator: Allocator, name: []const u8, expected: ?[64]u8) Error!Source {
        return switch (reader.loadDetailed(allocator, name, expected)) {
            .ok => |source| source,
            .failure => |refusal| refusal.code,
        };
    }

    /// Preserves the native snapshot cause with the live verification status.
    /// Failure details borrow no provider or request bytes.
    pub fn loadDetailed(reader: Reader, allocator: Allocator, name: []const u8, expected: ?[64]u8) Result {
        if (expected) |digest| _ = crypto.parseDigest(&digest) catch return failed(error.ExecutionChanged);
        var live = reader.registry.view() catch |err| return failed(err);
        var retained = false;
        defer if (!retained) live.deinit();
        const selected = live.get(name) catch |err| switch (err) {
            error.NotFound => return reader.restoreApproved(allocator, name, expected, err),
            else => return failed(err),
        };
        if (expected) |digest| {
            const actual = selected.executionDigest(allocator, reader.registry.digest) catch |err| return failed(err);
            if (actual == null or !std.mem.eql(u8, &actual.?, &digest))
                return reader.restoreApproved(allocator, name, digest, error.ExecutionChanged);
        }
        const body = reader.registry.loadBody(allocator, selected.*, expected) catch |err| switch (err) {
            error.BodyUnavailable => return reader.restoreApproved(allocator, name, expected, err),
            else => return failed(err),
        };
        retained = true;
        return .{ .ok = .{ .live = .{ .allocator = allocator, .view = live, .selected = selected, .body = body } } };
    }

    fn restoreApproved(reader: Reader, allocator: Allocator, name: []const u8, expected: ?[64]u8, live_error: Error) Result {
        const execution = expected orelse return failed(live_error);
        const archive = reader.archive orelse return failed(if (live_error == error.NotFound) error.ExecutionChanged else live_error);
        const denied: restore.ExecutionSnapshotError = .{ .code = .unavailable, .message = "Approved source snapshot is unavailable" };
        const io = reader.registry.io;
        io.checkCancel() catch |err| return failed(err);
        const selected = archive.authorize(archive.context, allocator, io, name, execution) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled, error.DigestFailed => |host| return failed(host),
            else => return archiveFailed(live_error, denied),
        } orelse return archiveFailed(live_error, denied);
        const restored = selected.restore(allocator, &execution) catch |err| return failed(err);
        var source = switch (restored) {
            .ok => |value| value,
            .failure => |refusal| return archiveFailed(live_error, refusal),
        };
        var retained = false;
        defer if (!retained) source.deinit();
        if (!std.mem.eql(u8, name, source.descriptor.name) or !std.mem.eql(u8, &execution, &source.execution))
            return archiveFailed(live_error, .{ .code = .corrupt, .message = "Approved snapshot belongs to another flow or execution" });
        io.checkCancel() catch |err| return failed(err);
        retained = true;
        return .{ .ok = .{ .archived = source } };
    }
};

fn failed(code: Error) Result {
    return .{ .failure = .{ .code = code } };
}

fn archiveFailed(live_error: Error, snapshot: restore.ExecutionSnapshotError) Result {
    return .{ .failure = .{
        .code = error.ExecutionChanged,
        .live_verification = if (live_error == error.BodyUnavailable) live_error else null,
        .snapshot = snapshot,
    } };
}

test {
    _ = @import("historical_source_conformance.zig");
}
