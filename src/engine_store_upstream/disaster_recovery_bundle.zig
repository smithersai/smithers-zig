//! Capture, verify and restore sealed SQLite backup directories.
const std = @import("std");
const artifact = @import("../artifacts/store.zig");
const filesystem = @import("../artifacts/filesystem.zig");
const runs = @import("../run_store_upstream.zig");
const model = @import("disaster_recovery_model.zig");
const files = @import("disaster_recovery_files.zig");
const roots = @import("disaster_recovery_roots.zig");
const fence = @import("disaster_recovery_fence.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const Error = model.Error;

pub const SnapshotHost = struct {
    context: ?*anyopaque,
    capture: *const fn (?*anyopaque, Allocator, Io, Dir) Error!void,
    inspect: *const fn (?*anyopaque, Allocator, Io, Dir) Error!roots.Snapshot,
};

pub const FenceHost = struct {
    context: ?*anyopaque,
    invalidate: *const fn (?*anyopaque, Allocator, Io, Dir, model.BackupManifest) Error!fence.Summary,
};

pub const ArtifactTier = struct {
    store: filesystem.FileStore,
    runtime: artifact.Runtime,
};

pub const Backup = struct {
    target: Dir,
    host: SnapshotHost,
    clock: runs.Clock,
    artifacts: ?ArtifactTier = null,
    limits: model.Limits = .{},
};

pub const Restore = struct {
    backup: Dir,
    target: Dir,
    clock: runs.Clock,
    limits: model.Limits = .{},
};

pub const Restored = struct {
    manifest: model.Manifest,
    fence: ?fence.Summary,
    database_file: []const u8 = model.database_file_name,
    objects_directory: []const u8 = model.objects_directory_name,

    pub fn deinit(result: *Restored) void {
        result.manifest.deinit();
        result.* = undefined;
    }
};

pub fn backup(allocator: Allocator, io: Io, options: Backup) Error!model.Manifest {
    try options.limits.validate();
    const created_at = try milliseconds(options.clock, io);
    var target = try files.Target.admit(io, options.target);
    errdefer target.discard(io);
    var manifest: model.Manifest = .{ .arena = .init(allocator), .value = undefined };
    errdefer manifest.arena.deinit();
    const arena = manifest.arena.allocator();

    const lease = if (options.artifacts) |tier| try acquire(tier, io) else null;
    defer if (options.artifacts) |tier| {
        if (lease) |owned| owned.release(tier.runtime);
    };
    target.snapshot = true;
    try options.host.capture(options.host.context, allocator, io, target.dir);
    var snapshot = try options.host.inspect(options.host.context, allocator, io, target.dir);
    defer snapshot.deinit();
    const limit = options.limits.max_file_size_bytes;
    const database = try files.stream(io, .{ .dir = target.dir, .name = model.database_file_name }, limit, null);
    var saved: std.ArrayList(model.ArtifactEntry) = .empty;
    if (options.artifacts) |tier| {
        const blobs = tier.store.list(tier.runtime, allocator) catch |err| return files.fromIo(err);
        defer allocator.free(blobs);
        std.mem.sortUnstable(filesystem.FileStore.SweepCandidate, blobs, {}, order);
        for (blobs) |blob| {
            try io.checkCancel();
            const address = blob.address.text();
            const source = try files.openDirectory(io, tier.store.root, address[0..2]);
            defer source.close(io);
            const output = try target.objects(io);
            defer output.close(io);
            const fanout = try files.makeDirectory(io, output, address[0..2]);
            defer fanout.close(io);
            const measured = try files.stream(io, .{ .dir = source, .name = &address }, limit, .{ .dir = fanout, .name = &address });
            if (!std.mem.eql(u8, &measured.sha256, &address)) return error.ArtifactCorruption;
            try files.syncDirectory(io, fanout);
            try files.syncDirectory(io, output);
            try saved.append(arena, .{ .digest = try arena.dupe(u8, &address), .sizeBytes = @floatFromInt(measured.size) });
            _ = snapshot.artifacts.remove(blob.address);
        }
    }
    if (snapshot.artifacts.count() != 0) return error.SnapshotIncomplete;

    const migrations = try arena.alloc(model.AppliedMigration, snapshot.migrations.len);
    for (snapshot.migrations, migrations) |entry, *captured| captured.* = .{
        .migrationId = entry.migrationId,
        .name = try arena.dupe(u8, entry.name),
    };
    manifest.value = .{
        .formatVersion = 1,
        .createdAtMs = @floatFromInt(created_at),
        .database = .{
            .file = model.database_file_name,
            .sha256 = try arena.dupe(u8, &database.sha256),
            .sizeBytes = @floatFromInt(database.size),
            .migrations = migrations,
        },
        .artifacts = saved.items,
    };
    const encoded = try model.Manifest.encode(allocator, manifest.value, options.limits);
    defer allocator.free(encoded);
    target.marker = model.manifest_file_name;
    try files.write(io, target.dir, model.manifest_file_name, encoded);
    try target.complete(io);
    return manifest;
}

pub fn verify(allocator: Allocator, io: Io, directory: Dir, limits: model.Limits) Error!model.Manifest {
    var manifest = try files.readManifest(allocator, io, directory, limits);
    errdefer manifest.deinit();
    try transfer(allocator, io, directory, manifest.value, limits.max_file_size_bytes, null);
    return manifest;
}

pub fn restore(allocator: Allocator, io: Io, options: Restore) Error!Restored {
    return restoreWith(allocator, io, options, null);
}

pub fn restoreAndFence(allocator: Allocator, io: Io, options: Restore, host: FenceHost) Error!Restored {
    return restoreWith(allocator, io, options, host);
}

fn restoreWith(allocator: Allocator, io: Io, options: Restore, host: ?FenceHost) Error!Restored {
    var manifest = try files.readManifest(allocator, io, options.backup, options.limits);
    errdefer manifest.deinit();
    var target = try files.Target.admit(io, options.target);
    errdefer target.discard(io);
    try transfer(allocator, io, options.backup, manifest.value, options.limits.max_file_size_bytes, &target);
    const fenced = if (host) |authority| try authority.invalidate(authority.context, allocator, io, target.dir, manifest.value) else null;
    const restored_at = try milliseconds(options.clock, io);
    var marker: Io.Writer.Allocating = .init(allocator);
    defer marker.deinit();
    std.json.Stringify.value(.{
        .formatVersion = 1,
        .restoredAtMs = restored_at,
        .backupCreatedAtMs = manifest.value.createdAtMs,
        .databaseSha256 = manifest.value.database.sha256,
    }, .{ .whitespace = .indent_2 }, &marker.writer) catch return error.OutOfMemory;
    marker.writer.writeByte('\n') catch return error.OutOfMemory;
    target.marker = model.restored_marker_file_name;
    try files.write(io, target.dir, model.restored_marker_file_name, marker.writer.buffered());
    try target.complete(io);
    return .{ .manifest = manifest, .fence = fenced };
}

fn transfer(allocator: Allocator, io: Io, source: Dir, manifest: model.BackupManifest, limit: u64, destination: ?*files.Target) Error!void {
    const target_db = if (destination) |target| owned: {
        target.snapshot = true;
        break :owned files.Location{ .dir = target.dir, .name = model.database_file_name };
    } else null;
    try files.copyChecked(io, .{ .dir = source, .name = model.database_file_name }, manifest.database.sha256, limit, target_db);
    if (manifest.artifacts.len == 0) return;
    const input = try files.openDirectory(io, source, model.objects_directory_name);
    defer input.close(io);
    var copied: std.StringHashMapUnmanaged(void) = .empty;
    defer copied.deinit(allocator);
    for (manifest.artifacts) |entry| {
        const dir = try files.openDirectory(io, input, entry.digest[0..2]);
        defer dir.close(io);
        if (destination) |target| {
            if ((try copied.getOrPut(allocator, entry.digest)).found_existing) {
                try files.copyChecked(io, .{ .dir = dir, .name = entry.digest }, entry.digest, limit, null);
                continue;
            }
            const output = try target.objects(io);
            defer output.close(io);
            const fanout = try files.makeDirectory(io, output, entry.digest[0..2]);
            defer fanout.close(io);
            try files.copyChecked(io, .{ .dir = dir, .name = entry.digest }, entry.digest, limit, .{ .dir = fanout, .name = entry.digest });
            try files.syncDirectory(io, fanout);
            try files.syncDirectory(io, output);
        } else {
            try files.copyChecked(io, .{ .dir = dir, .name = entry.digest }, entry.digest, limit, null);
        }
    }
}

fn milliseconds(clock: runs.Clock, io: Io) Error!i64 {
    return clock.now_ms(clock.context, io) catch |err| switch (err) {
        error.Canceled => error.Canceled,
        error.OutOfMemory => error.OutOfMemory,
        else => error.Io,
    };
}

fn acquire(tier: ArtifactTier, io: Io) Error!filesystem.FileStore.BackupLease {
    const start = Io.Clock.awake.now(io);
    while (true) {
        try io.checkCancel();
        if (tier.store.tryBackupLease(tier.runtime) catch |err| return files.fromIo(err)) |lease| return lease;
        if (Io.Clock.awake.now(io).nanoseconds - start.nanoseconds >= 120 * std.time.ns_per_s) return error.Io;
        try io.sleep(.fromMilliseconds(25), .awake);
    }
}

fn order(_: void, left: filesystem.FileStore.SweepCandidate, right: filesystem.FileStore.SweepCandidate) bool {
    return std.mem.order(u8, &left.address.bytes, &right.address.bytes) == .lt;
}
