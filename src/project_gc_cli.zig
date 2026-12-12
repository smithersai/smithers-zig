//! Native composition of the project's explicit retention command.
const std = @import("std");
const builtin = @import("builtin");
const gc = @import("project_gc.zig");
const db = @import("database.zig");
const sqlite = @import("database_sqlite.zig");
const scope = @import("sqlite_file_scope.zig");
const cas = @import("artifacts.zig");
const artifacts = @import("engine_store_upstream/artifact_gc.zig");
const snapshots = @import("registry/execution_snapshot.zig");

const Io = std.Io;
const Dir = Io.Dir;
const Allocator = std.mem.Allocator;

pub const help =
    \\Usage: smithers-zig gc --dry-run|--yes --sqlite-library <absolute library>
    \\                        [--project <directory>] [--older-than <duration>] [--json]
    \\The default retention window is 30d and the default project is the current directory.
    \\
;

const Arguments = struct {
    project: ?[]const u8 = null,
    sqlite_library: ?[]const u8 = null,
    duration: ?[]const u8 = null,
    dry_run: bool = false,
    yes: bool = false,
    json: bool = false,

    fn parse(args: []const []const u8) error{UsageError}!Arguments {
        var result: Arguments = .{};
        var index: usize = 0;
        while (index < args.len) : (index += 1) {
            const arg = args[index];
            const flag = if (same(arg, "--dry-run")) &result.dry_run else if (same(arg, "--yes")) &result.yes else if (same(arg, "--json")) &result.json else null;
            if (flag) |value| {
                if (value.*) return error.UsageError;
                value.* = true;
                continue;
            }
            const value = if (same(arg, "--project")) &result.project else if (same(arg, "--older-than")) &result.duration else if (same(arg, "--sqlite-library")) &result.sqlite_library else return error.UsageError;
            if (value.* != null or index + 1 == args.len) return error.UsageError;
            index += 1;
            const next = args[index];
            if (next.len == 0 or std.mem.startsWith(u8, next, "--") or std.mem.indexOfScalar(u8, next, 0) != null) return error.UsageError;
            value.* = next;
        }
        if (!result.dry_run and !result.yes) return error.UsageError;
        if (!std.fs.path.isAbsolute(result.sqlite_library orelse return error.UsageError)) return error.UsageError;
        if (gc.duration(result.duration orelse gc.default_retention) == null) return error.UsageError;
        return result;
    }
};

pub fn run(init: std.process.Init, output: *Io.Writer, args: []const []const u8) !u8 {
    if (args.len == 1 and same(args[0], "--help")) {
        try output.writeAll(help);
        return 0;
    }
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.UnsupportedBackend;
    const arguments = try Arguments.parse(args);
    const root = try Dir.cwd().openDir(init.io, arguments.project orelse ".", .{ .follow_symlinks = false, .iterate = true });
    defer root.close(init.io);
    var result = try sweepLocal(init.gpa, init.io, root, arguments);
    defer result.deinit();
    if (arguments.json) {
        try writeJson(output, &result);
    } else {
        try writeText(output, &result);
    }
    if (result.failures().len == 0) return 0;
    try output.flush();
    var diagnostics = Io.File.stderr().writerStreaming(init.io, &.{});
    const failures = result.failures();
    try diagnostics.interface.print("gc could not collect from {d} store{s}:\n", .{ failures.len, if (failures.len == 1) "" else "s" });
    for (failures) |failure| try diagnostics.interface.print("  {s}: {s}\n", .{ failure.database, failure.reason() });
    return 1;
}

fn sweepLocal(allocator: Allocator, io: Io, root: Dir, args: Arguments) !gc.Sweep {
    const name = try root.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(name);
    const options: gc.Options = .{ .dry_run = args.dry_run, .yes = args.yes, .older_than = args.duration orelse gc.default_retention };
    var project: gc.Project = .{ .name = name };
    const state = root.openDir(io, ".flows", .{ .follow_symlinks = false, .iterate = true }) catch |err| switch (err) {
        error.FileNotFound => return project.sweep(allocator, io, options),
        else => return err,
    };
    defer state.close(io);
    if ((try state.stat(io)).permissions.toMode() & 0o022 != 0) return error.UnsafeStateDirectory;

    var memory: std.heap.ArenaAllocator = .init(allocator);
    defer memory.deinit();
    const scratch = memory.allocator();
    const control_name = try std.fs.path.join(scratch, &.{ name, ".flows", "control.db" });
    const engine_name = try std.fs.path.join(scratch, &.{ name, ".flows", "engine.db" });
    const object_name = try std.fs.path.join(scratch, &.{ name, ".flows", "objects" });
    var library = try sqlite.Library.open(args.sqlite_library.?);
    defer library.close();
    var control: LocalStore = .{};
    defer control.deinit();
    var engine: LocalStore = .{};
    defer engine.deinit();
    project.control = control.location(allocator, io, state, &library, "control.db", control_name, args.dry_run);
    project.engine = engine.location(allocator, io, state, &library, "engine.db", engine_name, args.dry_run);
    var object_store: Objects = .{ .state = state, .writer = &engine.writer };
    if (engine.connection != null and try object_store.exists(io)) {
        project.artifacts = .{ .name = object_name, .context = &object_store, .collect = Objects.collect };
    }
    return project.sweep(allocator, io, options);
}

const LocalStore = struct {
    connection: ?sqlite.Connection = null,
    writer: db.DurableWriter = undefined,

    fn location(local: *LocalStore, allocator: Allocator, io: Io, state: Dir, library: *const sqlite.Library, leaf: []const u8, name: []const u8, dry_run: bool) ?gc.Location {
        local.open(allocator, io, state, library, leaf, dry_run) catch |err| {
            if (err == error.MissingFile) return null;
            return .{ .name = name, .state = .{ .unavailable = err } };
        };
        return .{ .name = name, .state = .{ .ready = .{ .writer = &local.writer, .clock = .real, .digest = .standard } } };
    }

    fn open(local: *LocalStore, allocator: Allocator, io: Io, state: Dir, library: *const sqlite.Library, leaf: []const u8, dry_run: bool) !void {
        var file = try scope.Database.inspect(allocator, io, state, leaf);
        defer file.deinit(allocator);
        local.connection = try sqlite.Connection.open(library, io, file.path, .{ .read_only = dry_run, .create = false, .no_follow = true, .busy_timeout_ms = 1000 });
        errdefer local.deinit();
        file.check(io) catch |err| switch (err) {
            error.MissingFile => return error.Io,
            else => return err,
        };
        const client = local.connection.?.service();
        if (!dry_run) _ = try client.execute(allocator, io, "PRAGMA foreign_keys=ON", &.{}, null);
        local.writer = .{ .client = client, .allocator = allocator, .io = io, .observer = .{ .context = null, .event = observe } };
    }

    fn deinit(local: *LocalStore) void {
        if (local.connection) |*connection| connection.close() catch |err| std.log.warn("retention SQLite close failed: {t}", .{err});
        local.connection = null;
    }
};

const Objects = struct {
    state: Dir,
    writer: *db.DurableWriter,

    fn exists(objects: Objects, io: Io) Io.Cancelable!bool {
        _ = objects.state.statFile(io, "objects", .{ .follow_symlinks = false }) catch |err| switch (err) {
            error.FileNotFound => return false,
            error.Canceled => return error.Canceled,
            // The final pass will report the concrete artifact access failure.
            else => return true,
        };
        return true;
    }

    fn collect(context: ?*anyopaque, allocator: Allocator, io: Io, digests: []const []const u8, dry_run: bool) !?artifacts.OwnedReport {
        const objects: *Objects = @ptrCast(@alignCast(context orelse return error.InvalidOptions));
        const root = objects.state.openDir(io, "objects", .{ .follow_symlinks = false, .iterate = true }) catch |err| switch (err) {
            error.FileNotFound => return null,
            else => return err,
        };
        defer root.close(io);
        const runtime = cas.runtime(io, .standard);
        var files: cas.filesystem.FileStore = .{ .root = root, .options = .{} };
        var memory: std.heap.ArenaAllocator = .init(allocator);
        defer memory.deinit();
        const scratch = memory.allocator();
        const limits: snapshots.Limits = .{};
        var source: cas.filesystem.FileStore = .{ .root = root, .options = .{ .max_blob_bytes = .limited(limits.manifest_bytes) } };
        const pins = try snapshotPins(objects.state, scratch, runtime, source.store(), limits, digests);
        const collector: artifacts.Store = .{ .writer = objects.writer, .runtime = runtime, .sweep = .fileSystem(&files) };
        return try collector.gc(allocator, .{ .dry_run = dry_run, .pins = pins });
    }
};

fn snapshotPins(state: Dir, allocator: Allocator, runtime: cas.Runtime, store: cas.Store, limits: snapshots.Limits, digests: []const []const u8) ![]const []const u8 {
    if (digests.len == 0) return &.{};
    const executions = state.openDir(runtime.io, "executions", .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => return error.ExecutionSnapshotMissing,
        else => return err,
    };
    defer executions.close(runtime.io);
    const reader: snapshots.Reader = .{ .executions = executions, .store = store, .runtime = runtime, .digest = .standard, .limits = limits };
    const resolved = try reader.roots(allocator, digests);
    switch (resolved) {
        .failure => |failure| return switch (failure.code) {
            .missing => error.ExecutionSnapshotMissing,
            .corrupt => error.ExecutionSnapshotCorrupt,
            .lockfile_changed => error.ExecutionSnapshotLockfileChanged,
            .unavailable => error.ExecutionSnapshotUnavailable,
        },
        .ok => |addresses| {
            defer allocator.free(addresses);
            const pins = try allocator.alloc([]const u8, addresses.len);
            for (pins, addresses) |*pin, address| pin.* = try allocator.dupe(u8, &address.text());
            return pins;
        },
    }
}

fn writeText(output: *Io.Writer, result: *const gc.Sweep) !void {
    const action = if (result.dry_run) "would collect" else "collected";
    for (result.reports()) |report| {
        try output.print("{s} {d} runs from {s}\n", .{ action, report.value.runs.len, report.value.database });
    }
    if (result.artifacts) |report| {
        try output.print("{s} {d} artifact blobs ({d} bytes)\n", .{ action, report.value.swept_digests.len, report.value.reclaimed_bytes });
    }
    if (result.reports().len == 0 and result.failures().len == 0) try output.writeAll("No project stores to collect.\n");
}

fn writeJson(output: *Io.Writer, result: *const gc.Sweep) !void {
    var json: std.json.Stringify = .{ .writer = output, .options = .{ .escape_unicode = true } };
    try json.beginObject();
    try json.objectField("olderThan");
    try json.write(result.older_than);
    try json.objectField("dryRun");
    try json.write(result.dry_run);
    try json.objectField("reports");
    try json.beginArray();
    for (result.reports()) |owned| {
        const report = owned.value;
        try json.beginObject();
        try json.objectField("database");
        try json.write(report.database);
        try json.objectField("olderThanMs");
        try json.write(report.older_than_ms);
        try json.objectField("runs");
        try json.write(report.runs);
        try json.objectField("deleted");
        try json.beginObject();
        for (report.deleted) |entry| {
            try json.objectField(entry.table);
            try json.write(entry.rows);
        }
        try json.endObject();
        try json.objectField("dryRun");
        try json.write(report.dry_run);
        try json.endObject();
    }
    try json.endArray();
    if (result.artifacts) |owned| {
        const report = owned.value;
        try json.objectField("artifacts");
        try json.beginObject();
        try json.objectField("scannedBlobs");
        try json.write(report.scanned_blobs);
        try json.objectField("liveDigests");
        try json.write(report.live_digests);
        try json.objectField("sweptDigests");
        try json.beginArray();
        for (report.swept_digests) |digest| try json.write(&digest.text());
        try json.endArray();
        try json.objectField("reclaimedBytes");
        try json.write(report.reclaimed_bytes);
        try json.objectField("keptByGrace");
        try json.write(report.kept_by_grace);
        try json.objectField("dryRun");
        try json.write(report.dry_run);
        try json.endObject();
    }
    try json.objectField("failures");
    try json.beginArray();
    for (result.failures()) |failure| try json.write(.{ .database = failure.database, .reason = failure.reason() });
    try json.endArray();
    try json.endObject();
    try output.writeByte('\n');
}

fn observe(_: ?*anyopaque, event: db.WriteObserver.Event, err: db.DatabaseError) void {
    std.log.warn("project retention writer {t}: {t}", .{ event, err });
}

fn same(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}
