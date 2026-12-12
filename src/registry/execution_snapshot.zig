//! Read-only roots and descriptor lookup for retained Smithers source closures.
const std = @import("std");
const artifact = @import("../artifacts/store.zig");
const crypto = @import("../crypto.zig");
const object_order = @import("../bounded_json/object_order.zig");
const filesystem = @import("../platform_node/filesystem.zig");
const descriptor = @import("descriptor.zig");
const schema = @import("execution_snapshot_schema.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;
pub const Error = Allocator.Error || Io.Cancelable;

pub const ExecutionSnapshotError = struct {
    code: enum { missing, corrupt, lockfile_changed, unavailable },
    message: []const u8,
    /// Present only when the index is missing. A missing CAS blob is damage.
    index_missing: ?bool = null,
    cause: ?anyerror = null,

    pub const tag = "@smthrs/registry/ExecutionSnapshotError";
};

pub const Limits = struct {
    index_bytes: usize = 4096,
    manifest_bytes: usize = 16 * 1024 * 1024,
    json_depth: usize = 128,
    json_tokens: usize = 400_000,
};

pub const Roots = union(enum) {
    /// Caller frees this slice with the allocator it passed to `roots`.
    ok: []artifact.Digest,
    failure: ExecutionSnapshotError,
};

pub const Lockfiles = struct {
    context: ?*anyopaque,
    measure: *const fn (?*anyopaque, Allocator, Io) anyerror![64]u8,
};

pub const OwnedDescriptor = struct {
    arena: std.heap.ArenaAllocator,
    value: descriptor.Descriptor,

    pub fn deinit(owned: *OwnedDescriptor) void {
        owned.arena.deinit();
        owned.* = undefined;
    }
};

pub const Lookup = union(enum) { ok: OwnedDescriptor, failure: ExecutionSnapshotError };

pub const Reader = struct {
    /// The caller owns the directory handle and authorizes its acquisition.
    /// Index names come solely from verified lowercase execution IDs.
    executions: Io.Dir,
    store: artifact.Store,
    runtime: artifact.Runtime,
    digest: crypto.Digest,
    limits: Limits = .{},
    leaf_opener: filesystem.LeafOpener = .native,

    /// Each manifest is a verified CAS read. Module contents and live lockfiles
    /// are irrelevant to reachability and are never read here.
    pub fn roots(reader: Reader, allocator: Allocator, digests: []const []const u8) Error!Roots {
        var found: std.AutoArrayHashMapUnmanaged(artifact.Digest, void) = .empty;
        defer found.deinit(allocator);
        for (digests) |requested| {
            var arena: std.heap.ArenaAllocator = .init(allocator);
            defer arena.deinit();
            const scratch = arena.allocator();
            const verified = try reader.readManifest(scratch, requested);
            const manifest = switch (verified) {
                .ok => |value| value,
                .failure => |failure| return .{ .failure = failure },
            };
            try found.put(allocator, manifest.address, {});
            for (manifest.modules) |addr| {
                try reader.runtime.io.checkCancel();
                try found.put(allocator, addr, {});
            }
        }
        return .{ .ok = try allocator.dupe(artifact.Digest, found.keys()) };
    }

    /// Descriptor metadata has the upstream lockfile drift check. The named
    /// host owns the measurement service and the project paths it can read.
    pub fn lookup(reader: Reader, allocator: Allocator, requested: []const u8, lockfiles: Lockfiles) Error!Lookup {
        var arena: std.heap.ArenaAllocator = .init(allocator);
        var transferred = false;
        defer if (!transferred) arena.deinit();
        const verified = try reader.readManifest(arena.allocator(), requested);
        const manifest = switch (verified) {
            .ok => |value| value,
            .failure => |failure| return .{ .failure = failure },
        };
        const measured = lockfiles.measure(lockfiles.context, allocator, reader.runtime.io) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |precise| return precise,
            else => return .{ .failure = .{ .code = .corrupt, .message = "Cannot read execution snapshot", .cause = err } },
        };
        if (!std.mem.eql(u8, &measured, manifest.lockfiles)) return .{ .failure = .{
            .code = .lockfile_changed,
            .message = "Project lockfiles changed after admission",
        } };
        transferred = true;
        return .{ .ok = .{ .arena = arena, .value = manifest.descriptor } };
    }

    /// Reads the index and verifies the manifest identity. Returned data
    /// borrows the caller's arena.
    pub fn readManifest(reader: Reader, allocator: Allocator, requested: []const u8) Error!ManifestResult {
        const digest = artifact.Digest.parse(requested) catch return .{ .failure = .{
            .code = .corrupt,
            .message = "Invalid execution digest",
        } };
        var name: [69]u8 = undefined;
        name[0..64].* = digest.text();
        name[64..].* = ".json".*;
        const index_bytes = reader.readIndex(allocator, &name) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |precise| return precise,
            error.FileNotFound => return .{ .failure = .{
                .code = .missing,
                .message = "Execution snapshot is unavailable",
                .index_missing = true,
                .cause = err,
            } },
            else => return .{ .failure = .{ .code = .unavailable, .message = "Cannot read execution snapshot index", .cause = err } },
        };
        const index = reader.parse(allocator, index_bytes, reader.limits.index_bytes) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |precise| return precise,
            else => return corrupt(err),
        };
        const address = if (index == .string) artifact.Digest.parse(index.string) catch null else null;
        const blob = address orelse return .{ .failure = .{ .code = .corrupt, .message = "Invalid execution snapshot index" } };
        const read = reader.store.getAddress(reader.runtime, allocator, blob) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |precise| return precise,
            else => return corrupt(err),
        };
        const bytes = switch (read) {
            .found => |bytes| bytes,
            .corruption => return corrupt(error.ArtifactCorruption),
            .missing => return .{ .failure = .{
                .code = .missing,
                .message = "Cannot read execution snapshot",
                .cause = error.ArtifactMissing,
            } },
        };
        const value = reader.parse(allocator, bytes, reader.limits.manifest_bytes) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |precise| return precise,
            else => return corrupt(err),
        };
        const manifest = decodeManifest(allocator, blob, value) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return corrupt(err),
        };
        const identity = manifest.descriptor.executionDigest(allocator, reader.digest) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return corrupt(err),
        };
        if (identity == null or !std.mem.eql(u8, requested, &identity.?) or !std.mem.eql(u8, requested, manifest.execution))
            return .{ .failure = .{ .code = .corrupt, .message = "Execution snapshot descriptor identity differs" } };
        if (descriptor.field(manifest.descriptor.value, "lockfiles")) |lockfiles| {
            if (!std.mem.eql(u8, lockfiles.object.get("digest").?.string, manifest.lockfiles))
                return .{ .failure = .{ .code = .corrupt, .message = "Execution snapshot lockfiles differ from its descriptor" } };
        }
        try reader.runtime.io.checkCancel();
        return .{ .ok = manifest };
    }

    fn readIndex(reader: Reader, allocator: Allocator, name: []const u8) (Error || error{ FileNotFound, IndexReadFailed, IndexTooLarge })![]u8 {
        const io = reader.runtime.io;
        try io.checkCancel();
        const before = reader.executions.statFile(io, name, .{ .follow_symlinks = false }) catch |err| return indexError(err);
        if (before.kind != .file) return error.IndexReadFailed;
        if (before.size > reader.limits.index_bytes) return error.IndexTooLarge;
        const opener = reader.leaf_opener;
        const file = opener.open(opener.context, io, reader.executions, name, .read) catch |err| return indexError(err);
        defer file.close(io);
        const opened = file.stat(io) catch |err| return indexError(err);
        if (!sameRegularFile(before, opened)) return error.IndexReadFailed;
        const bytes = try allocator.alloc(u8, @intCast(opened.size));
        errdefer allocator.free(bytes);
        const length = file.readPositionalAll(io, bytes, 0) catch |err| return indexError(err);
        const after = file.stat(io) catch |err| return indexError(err);
        if (length != bytes.len or !sameRegularFile(opened, after)) return error.IndexReadFailed;
        try io.checkCancel();
        return bytes;
    }

    fn parse(reader: Reader, allocator: Allocator, wire: []const u8, limit: usize) (Error || error{ InvalidSnapshotJson, SnapshotJsonLimit })!Json {
        if (wire.len > limit) return error.SnapshotJsonLimit;
        const bytes = if (std.mem.startsWith(u8, wire, "\xef\xbb\xbf")) wire[3..] else wire;
        var scanner = std.json.Scanner.initCompleteInput(allocator, bytes);
        defer scanner.deinit();
        var depth: usize = 0;
        var tokens: usize = 0;
        while (true) {
            if (tokens == reader.limits.json_tokens) return error.SnapshotJsonLimit;
            if (tokens % 1024 == 0) try reader.runtime.io.checkCancel();
            tokens += 1;
            const token = scanner.next() catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.InvalidSnapshotJson,
            };
            switch (token) {
                .end_of_document => break,
                .object_begin, .array_begin => {
                    if (depth == reader.limits.json_depth) return error.SnapshotJsonLimit;
                    depth += 1;
                },
                .object_end, .array_end => depth -= 1,
                else => {},
            }
        }
        return std.json.parseFromSliceLeaky(Json, allocator, bytes, .{ .duplicate_field_behavior = .use_last }) catch |err| switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            else => error.InvalidSnapshotJson,
        };
    }
};

pub const Manifest = struct {
    address: artifact.Digest,
    wire: Json,
    execution: []const u8,
    descriptor: descriptor.Descriptor,
    lockfiles: []const u8,
    modules: []const artifact.Digest,
};
pub const ManifestResult = union(enum) { ok: Manifest, failure: ExecutionSnapshotError };

fn decodeManifest(allocator: Allocator, address: artifact.Digest, value: Json) (Allocator.Error || error{InvalidSnapshotSchema})!Manifest {
    if (value != .object) return error.InvalidSnapshotSchema;
    const execution = value.object.get("executionDigest") orelse return error.InvalidSnapshotSchema;
    const entry = value.object.get("entry") orelse return error.InvalidSnapshotSchema;
    const lockfiles = value.object.get("lockfileDigest") orelse return error.InvalidSnapshotSchema;
    const modules = value.object.get("modules") orelse return error.InvalidSnapshotSchema;
    const declaration = value.object.get("descriptor") orelse return error.InvalidSnapshotSchema;
    const compiled = value.object.get("compiled") orelse return error.InvalidSnapshotSchema;
    if (execution != .string or entry != .string or lockfiles != .string or modules != .object)
        return error.InvalidSnapshotSchema;
    const addresses = try allocator.alloc(artifact.Digest, modules.object.count());
    const order = try object_order.indices(allocator, modules.object.keys());
    for (addresses, 0..) |*addr, i| {
        const index = if (order) |indices| indices[i] else i;
        addr.* = try moduleAddress(modules.object.values()[index]);
    }
    try schema.validateCompiled(compiled);
    const decoded = descriptor.Descriptor.decodeWire(allocator, declaration) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidSnapshotSchema,
    };
    return .{ .address = address, .wire = value, .execution = execution.string, .descriptor = decoded, .lockfiles = lockfiles.string, .modules = addresses };
}

fn moduleAddress(value: Json) error{InvalidSnapshotSchema}!artifact.Digest {
    if (value != .string) return error.InvalidSnapshotSchema;
    return artifact.Digest.parse(value.string) catch error.InvalidSnapshotSchema;
}

fn sameRegularFile(before: Io.File.Stat, after: Io.File.Stat) bool {
    // Pin publishes with a hard link; it can still be removing its temporary.
    return after.kind == .file and after.inode == before.inode and after.size == before.size and
        after.mtime.nanoseconds == before.mtime.nanoseconds;
}

const IndexError = Error || error{ FileNotFound, IndexReadFailed };

fn indexError(err: anyerror) IndexError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        error.FileNotFound => error.FileNotFound,
        else => error.IndexReadFailed,
    };
}

fn corrupt(err: anyerror) ManifestResult {
    return .{ .failure = .{ .code = .corrupt, .message = "Cannot read execution snapshot", .cause = err } };
}

test {
    _ = @import("execution_snapshot_conformance.zig");
}
