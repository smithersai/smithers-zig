//! Native file-backed cache composition for an explicit loopback deployment.
//! The caller manages the private storage root, SQLite library, and local socket.
//! Cloud resource provisioning remains outside this local owner.
const std = @import("std");
const builtin = @import("builtin");
const db = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");
const crypto = @import("../crypto.zig");
const admission = @import("../build_infra/admission.zig");
const contract = @import("store.zig");
const files = @import("filesystem.zig");
const authority = @import("hosted_authority.zig");
const listener = @import("hosted_listener.zig");
const http = @import("http_server.zig");
const d1 = @import("d1_action_cache.zig");
pub const schema = @import("d1/install.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Runtime = contract.Runtime;

pub const Error = contract.ArtifactStoreError || authority.ConfigError || d1.Error || schema.Error || error{
    InvalidStorageRoot,
    InvalidStorageFile,
    StorageMoved,
    ReadinessInvalid,
};

pub const database_filename = "actions.sqlite";
const artifact_directory = "objects";
const mount_prefix = "cache-";

pub const Dependencies = struct {
    io: Io,
    digest: crypto.Digest,
    sqlite_library: *const sqlite.Library,
    /// The host supplies an already-open private directory and keeps its
    /// ancestor paths under its control while the cache is open.
    root: Io.Dir,
    /// The listening socket is already bound to loopback and remains owned by the host.
    socket: *Io.net.Server,
    observer: ?contract.Observer = null,
};

pub const Config = struct {
    authority: authority.Config,
    limits: http.Limits = .{},
    listener_options: listener.Options = .{},
};

/// The returned owner has a stable address for its borrowed service pointers.
/// Each namespace gets one private child containing its action DB and digest CAS.
pub const Owner = struct {
    allocator: Allocator,
    runtime: Runtime,
    directory: Io.Dir,
    connection: sqlite.Connection,
    binding: d1.SqliteBinding,
    actions: d1.Store,
    blobs: files.FileStore,
    authority: authority.Authority,
    cache: http.Server,
    ingress: listener.Listener,

    pub fn open(allocator: Allocator, deps: Dependencies, config: Config) Error!*Owner {
        if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.UnsupportedBackend;
        // The pinned statement adapter uses RETURNING (SQLite 3.35).
        if (deps.sqlite_library.versionNumber() < 3_035_000) return error.UnsupportedBackend;
        if (!admission.validKey(config.authority.namespace)) return error.InvalidNamespace;
        const runtime: Runtime = .{
            .io = deps.io,
            .hash = .{ .context = deps.digest.context, .hash_fn = deps.digest.sha256_fn },
            .observer = deps.observer,
        };

        const owner = try allocator.create(Owner);
        errdefer allocator.destroy(owner);
        owner.allocator = allocator;
        owner.runtime = runtime;
        owner.authority = try authority.Authority.init(allocator, deps.digest, config.authority);
        errdefer owner.authority.deinit();

        const namespace = owner.authority.namespace;
        owner.cache = try http.Server.init(namespace, .{ .files = &owner.blobs }, owner.authority.service(), owner.authority.budget(), config.limits);
        owner.ingress = try listener.Listener.init(deps.socket, &owner.cache, .{
            .context = owner,
            .check = checkReadiness,
        }, config.listener_options);
        const root = deps.root.openDir(deps.io, ".", .{ .follow_symlinks = false, .iterate = true }) catch |err|
            return contract.hostFailure(runtime, err);
        defer root.close(deps.io);
        _ = try checkDirectory(runtime, root);
        const child = try directoryName(deps.digest, namespace);
        owner.directory = try openChild(runtime, root, &child);
        errdefer owner.directory.close(deps.io);
        const dir_info = try checkDirectory(runtime, owner.directory);

        const expected_file = try prepareDatabase(runtime, owner.directory);
        var path_buffer: [std.fs.max_path_bytes]u8 = undefined;
        const path_len = owner.directory.realPath(deps.io, &path_buffer) catch |err| return contract.hostFailure(runtime, err);
        const canonical_path = path_buffer[0..path_len];
        if (!std.fs.path.isAbsolute(canonical_path)) return error.InvalidStorageRoot;
        const filename = try std.fmt.allocPrintSentinel(allocator, "{s}/{s}", .{ canonical_path, database_filename }, 0);
        defer allocator.free(filename);

        // SQLite uses full paths for its journaling files. Compare the
        // canonical name with the pinned directory before and after opening.
        try verifyPath(runtime, canonical_path, dir_info.inode, expected_file.inode);
        owner.connection = try sqlite.Connection.open(deps.sqlite_library, deps.io, filename, .{ .create = false, .no_follow = true });
        errdefer owner.connection.close() catch |err| runtime.report(.cleanup_failed, err);
        try verifyPath(runtime, canonical_path, dir_info.inode, expected_file.inode);

        const client = owner.connection.service();
        _ = try client.execute(allocator, deps.io, "PRAGMA synchronous = FULL", &.{}, null);
        var writer: db.DurableWriter = .{
            .client = client,
            .io = deps.io,
            .allocator = allocator,
            .observer = .{ .context = owner, .event = schemaEvent },
            .retry = .{ .max_attempts = 3, .delay_ms = 5, .max_delay_ms = 25 },
        };
        _ = try schema.install(&writer, namespace);
        owner.binding = try d1.SqliteBinding.init(client);
        owner.actions = try d1.Store.init(namespace, allocator, owner.binding.service());

        owner.blobs = try files.FileStore.open(runtime, owner.directory, artifact_directory, .{
            .max_blob_bytes = .limited(config.limits.max_artifact_bytes),
        });
        errdefer owner.blobs.deinit(runtime);
        _ = try checkDirectory(runtime, owner.blobs.root);
        owner.cache.actions = owner.actions.service();
        return owner;
    }

    pub fn address(owner: *const Owner) Io.net.IpAddress {
        return owner.ingress.address();
    }

    pub fn serveOne(owner: *Owner) !void {
        return owner.ingress.serveOne(owner.runtime, owner.allocator);
    }

    pub fn run(owner: *Owner, connections: usize) !void {
        return owner.ingress.run(owner.runtime, owner.allocator, connections);
    }

    /// The caller cancels and joins serveOne or run tasks before closing.
    /// The listening socket, root handle, and library remain caller-owned.
    pub fn close(owner: *Owner) Error!void {
        try owner.connection.close();
        owner.blobs.deinit(owner.runtime);
        owner.directory.close(owner.runtime.io);
        owner.authority.deinit();
        owner.allocator.destroy(owner);
    }

    fn schemaEvent(pointer: ?*anyopaque, _: db.WriteObserver.Event, err: db.DatabaseError) void {
        const owner: *const Owner = @ptrCast(@alignCast(pointer orelse return));
        owner.runtime.report(.storage_failed, err);
    }

    fn checkReadiness(pointer: ?*anyopaque, io: Io, timeout: Io.Timeout) contract.ArtifactStoreError!void {
        const owner: *Owner = @ptrCast(@alignCast(pointer orelse return error.InvalidConfiguration));
        const Status = struct {
            ok: bool = false,

            fn read(context: ?*anyopaque, row: []const db.Field) db.DatabaseError!void {
                const status: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
                if (status.ok or row.len != 1 or row[0].value != .integer or row[0].value.integer != 1)
                    return error.Schema;
                status.ok = true;
            }
        };
        var status: Status = .{};
        const sql = owner.binding.service();
        sql.execute(sql.context, owner.allocator, io, timeout, "SELECT 1 AS ok", &.{}, .{
            .context = &status,
            .row = Status.read,
        }) catch |err| return contract.hostFailure(owner.runtime, err);
        if (!status.ok) return contract.hostFailure(owner.runtime, error.ReadinessInvalid);

        const bound = owner.blobs.root.stat(io) catch |err| return contract.hostFailure(owner.runtime, err);
        const directory = owner.directory.statFile(io, artifact_directory, .{ .follow_symlinks = false }) catch |err|
            return contract.hostFailure(owner.runtime, err);
        if (directory.kind != .directory or directory.inode != bound.inode)
            return contract.hostFailure(owner.runtime, error.ReadinessInvalid);
    }
};

pub fn directoryName(digest: crypto.Digest, namespace: []const u8) Error![mount_prefix.len + 64]u8 {
    if (!admission.validKey(namespace)) return error.InvalidNamespace;
    return mount_prefix.* ++ try digest.digest(namespace);
}

fn checkDirectory(runtime: Runtime, directory: Io.Dir) Error!Io.Dir.Stat {
    const info = directory.stat(runtime.io) catch |err| return contract.hostFailure(runtime, err);
    if (info.kind != .directory or info.permissions.toMode() & 0o077 != 0) return error.InvalidStorageRoot;
    return info;
}

fn openChild(runtime: Runtime, root: Io.Dir, child: []const u8) Error!Io.Dir {
    root.createDir(runtime.io, child, .fromMode(0o700)) catch |err| switch (err) {
        error.PathAlreadyExists => {},
        else => return contract.hostFailure(runtime, err),
    };
    const directory = root.openDir(runtime.io, child, .{ .follow_symlinks = false, .iterate = true }) catch |err| switch (err) {
        error.SymLinkLoop, error.NotDir => return error.InvalidStorageRoot,
        else => return contract.hostFailure(runtime, err),
    };
    errdefer directory.close(runtime.io);
    const parent: Io.File = .{ .handle = root.handle, .flags = .{ .nonblocking = false } };
    parent.sync(runtime.io) catch |err| return contract.hostFailure(runtime, err);
    return directory;
}

fn prepareDatabase(runtime: Runtime, directory: Io.Dir) Error!Io.File.Stat {
    var sidecars = false;
    for ([_][]const u8{ database_filename ++ "-journal", database_filename ++ "-wal", database_filename ++ "-shm" }) |name| {
        if (try regularFile(runtime, directory, name) != null) sidecars = true;
    }
    if (try regularFile(runtime, directory, database_filename)) |info| return info;
    if (sidecars) return error.InvalidStorageFile;
    const file = directory.createFile(runtime.io, database_filename, .{
        .exclusive = true,
        .permissions = .fromMode(0o600),
    }) catch |err| switch (err) {
        error.PathAlreadyExists => return (try regularFile(runtime, directory, database_filename)) orelse error.StorageMoved,
        else => return contract.hostFailure(runtime, err),
    };
    defer file.close(runtime.io);
    file.sync(runtime.io) catch |err| return contract.hostFailure(runtime, err);
    const entry: Io.File = .{ .handle = directory.handle, .flags = .{ .nonblocking = false } };
    entry.sync(runtime.io) catch |err| return contract.hostFailure(runtime, err);
    return file.stat(runtime.io) catch |err| return contract.hostFailure(runtime, err);
}

fn regularFile(runtime: Runtime, directory: Io.Dir, name: []const u8) Error!?Io.File.Stat {
    const info = directory.statFile(runtime.io, name, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => return contract.hostFailure(runtime, err),
    };
    if (info.kind != .file or info.nlink != 1 or info.permissions.toMode() & 0o077 != 0) return error.InvalidStorageFile;
    return info;
}

fn verifyPath(runtime: Runtime, canonical_path: []const u8, dir_id: Io.File.INode, file_id: Io.File.INode) Error!void {
    const directory = Io.Dir.openDirAbsolute(runtime.io, canonical_path, .{ .follow_symlinks = false }) catch |err|
        return contract.hostFailure(runtime, err);
    defer directory.close(runtime.io);
    const info = try checkDirectory(runtime, directory);
    if (info.inode != dir_id) return error.StorageMoved;
    const file = (try regularFile(runtime, directory, database_filename)) orelse return error.StorageMoved;
    if (file.inode != file_id) return error.StorageMoved;
}
