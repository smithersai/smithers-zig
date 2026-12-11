//! The pinned Vitest corpus layout over explicitly preopened directories.
const std = @import("std");
const builtin = @import("builtin");
const corpus = @import("corpus.zig");
const canonical = @import("../canonical.zig");
const crypto = @import("../crypto.zig");
const guarded_file = @import("../testing/recorded_file.zig");
const guarded_fs = @import("../testing/recorded_store_fs.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const File = Io.File;

pub const Error = Allocator.Error || Io.Cancelable || error{
    InvalidCorpusPath,
    UnsafeCorpusPath,
    CorpusChanged,
    CorpusLimit,
    CorpusIo,
    CorpusCommitUncertain,
    UnsupportedCorpusFilesystem,
};

const temp_suffix = ".tmp";
const max_target_bytes = 4096;
const max_component_bytes = 255;
const max_layout_bytes = 4096;
const stem_bytes = 64;
const hex_bytes = 16;
const StageName = [".smthrs-".len + 32 + temp_suffix.len]u8;

pub const Operations = struct {
    context: ?*anyopaque = null,
    /// Fill the per-publication staging nonce. Collisions are retried without
    /// opening or deleting the existing name.
    nonce: *const fn (?*anyopaque, Io, *[16]u8) Error!void = nativeNonce,
    /// Persist a directory's completed metadata operations.
    sync: *const fn (?*anyopaque, Io, Dir) Error!void = nativeSync,
    open_regular: guarded_file.OpenRegular = .{},
};

pub const Layout = struct {
    allocator: Allocator,
    failures: []u8,
    inputs: []u8,

    pub fn deinit(paths: *Layout) void {
        paths.allocator.free(paths.failures);
        paths.allocator.free(paths.inputs);
        paths.* = undefined;
    }
};

/// Return the two upstream paths for a test file relative to a repository
/// root. The caller opens these locations under its own authority.
pub fn layout(allocator: Allocator, relative_test_file: []const u8) Error!Layout {
    if (relative_test_file.len > max_layout_bytes or !std.unicode.utf8ValidateSlice(relative_test_file)) return error.InvalidCorpusPath;
    var parts = std.mem.splitScalar(u8, relative_test_file, '/');
    while (parts.next()) |part| try validateComponent(part);
    const slash = std.mem.findScalarLast(u8, relative_test_file, '/');
    const parent = if (slash) |position| relative_test_file[0 .. position + 1] else "";
    const base = if (slash) |position| relative_test_file[position + 1 ..] else relative_test_file;
    const failures = try std.mem.concat(allocator, u8, &.{ parent, "__fuzz__/", base });
    errdefer allocator.free(failures);
    const inputs = try std.mem.concat(allocator, u8, &.{ "node_modules/.cache/effect-fuzz/", relative_test_file });
    return .{ .allocator = allocator, .failures = failures, .inputs = inputs };
}

pub const Segment = struct {
    bytes: [stem_bytes + 1 + hex_bytes]u8 = undefined,
    len: usize,

    pub fn slice(name: *const Segment) []const u8 {
        return name.bytes[0..name.len];
    }
};

/// Match the source's ASCII-safe prefix and first 16 SHA-256 hex digits.
pub fn segment(digest: crypto.Digest, id: []const u8) Error!Segment {
    if (id.len > max_target_bytes or !std.unicode.utf8ValidateSlice(id)) return error.InvalidCorpusPath;
    var name: Segment = .{ .len = 0 };
    var replacing = false;
    for (id) |byte| {
        if (name.len == stem_bytes) break;
        if (std.ascii.isAlphanumeric(byte) or byte == '.' or byte == '_' or byte == '-') {
            name.bytes[name.len] = byte;
            name.len += 1;
            replacing = false;
        } else if (!replacing) {
            name.bytes[name.len] = '-';
            name.len += 1;
            replacing = true;
        }
    }
    const hash = digest.hash(id) catch return error.CorpusIo;
    const hex = std.fmt.bytesToHex(hash, .lower);
    name.bytes[name.len] = '-';
    name.len += 1;
    name.bytes[name.len..][0..hex_bytes].* = hex[0..hex_bytes].*;
    name.len += hex_bytes;
    return name;
}

/// The caller authorizes and owns both base directory handles for as long
/// as this store and its campaign port are in use.
pub const Store = struct {
    failures: Dir,
    inputs: Dir,
    digest: crypto.Digest,
    limits: corpus.Limits = .{},
    max_scanned_entries: usize = 4096,
    operations: Operations = .{},

    const port: corpus.Port.VTable = .{ .load = loadPort, .save = savePort };

    pub fn service(store: *const Store) corpus.Port {
        return .{ .context = store, .vtable = &port };
    }

    fn loadPort(context: *const anyopaque, allocator: Allocator, io: Io, id: []const u8) corpus.FuzzError!corpus.Snapshot {
        const store: *const Store = @ptrCast(@alignCast(context));
        return store.load(allocator, io, id) catch |err| return fuzzError(err);
    }

    fn savePort(context: *const anyopaque, allocator: Allocator, io: Io, id: []const u8, entry: corpus.StoredEntry) corpus.FuzzError!void {
        const store: *const Store = @ptrCast(@alignCast(context));
        return store.save(allocator, io, id, entry) catch |err| return fuzzError(err);
    }

    pub fn load(store: Store, allocator: Allocator, io: Io, id: []const u8) Error!corpus.Snapshot {
        const name = try segment(store.digest, id);
        try supported(io);
        for (0..3) |_| {
            return store.loadSegment(allocator, io, name.slice()) catch |err| switch (err) {
                error.CorpusChanged => continue,
                else => return err,
            };
        }
        return error.CorpusChanged;
    }

    fn loadSegment(store: Store, allocator: Allocator, io: Io, name: []const u8) Error!corpus.Snapshot {
        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        const owner = arena.allocator();
        var entries: std.ArrayList(corpus.StoredEntry) = .empty;
        var scan_budget = store.max_scanned_entries;
        var byte_budget = store.limits.max_store_bytes;
        for ([_]corpus.Kind{ .Failure, .Input }) |kind| {
            const base = store.root(kind);
            const target = (try openTarget(io, base, name, false)) orelse continue;
            defer target.dir.close(io);
            var names = try list(owner, io, target.dir, &scan_budget, store.limits.max_entries - entries.items.len);
            defer names.deinit(owner);
            std.mem.sort([]const u8, names.items, {}, lessThan);
            try entries.ensureUnusedCapacity(owner, names.items.len);
            for (names.items) |key| {
                var remaining = @min(byte_budget, store.limits.max_entry_bytes);
                const part = (guarded_file.readOptional(owner, io, target.dir, key, &remaining, store.operations.open_regular) catch |err|
                    return fileError(err)) orelse return error.CorpusChanged;
                if (!std.unicode.utf8ValidateSlice(part.bytes)) return error.CorpusIo;
                byte_budget -= part.bytes.len;
                entries.appendAssumeCapacity(.{ .kind = kind, .key = key, .text = part.bytes });
            }
            try verifyTarget(io, base, name, target);
        }
        return .{ .arena = arena, .entries = entries.items, .revision = null };
    }

    pub fn save(store: Store, allocator: Allocator, io: Io, id: []const u8, entry: corpus.StoredEntry) Error!void {
        const name = try segment(store.digest, id);
        try supported(io);
        try validateComponent(entry.key);
        if (std.mem.endsWith(u8, entry.key, temp_suffix)) return error.InvalidCorpusPath;
        if (entry.text.len > store.limits.max_entry_bytes or entry.text.len > store.limits.max_store_bytes) return error.CorpusLimit;
        if (!std.unicode.utf8ValidateSlice(entry.text)) return error.CorpusIo;

        // Native writers sharing the failures root serialize their budget
        // checks without publishing a permanent lock file in the corpus.
        const lock_dir = store.failures.openDir(io, ".", .{ .iterate = true, .follow_symlinks = false, .access_sub_paths = false }) catch |err|
            return ioError(err);
        defer lock_dir.close(io);
        const lock: File = .{ .handle = lock_dir.handle, .flags = .{ .nonblocking = false } };
        lock.lock(io, .exclusive) catch |err| return ioError(err);
        defer lock.unlock(io);
        try store.checkCapacity(allocator, io, name.slice(), entry);

        const base = store.root(entry.kind);
        const target = (try openTarget(io, base, name.slice(), true)) orelse return error.CorpusChanged;
        defer target.dir.close(io);
        try store.publish(io, base, name.slice(), target, entry);
    }

    fn checkCapacity(store: Store, allocator: Allocator, io: Io, name: []const u8, entry: corpus.StoredEntry) Error!void {
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        var scans = store.max_scanned_entries;
        if (store.limits.max_entries == 0) return error.CorpusLimit;
        var slots = store.limits.max_entries - 1;
        var remaining = store.limits.max_store_bytes - entry.text.len;
        for ([_]corpus.Kind{ .Failure, .Input }) |kind| {
            const base = store.root(kind);
            const target = (try openTarget(io, base, name, false)) orelse continue;
            defer target.dir.close(io);
            var names = try list(scratch, io, target.dir, &scans, store.limits.max_entries);
            defer names.deinit(scratch);
            for (names.items) |key| {
                const stat = (try namedStat(io, target.dir, key)) orelse return error.CorpusChanged;
                if (stat.kind != .file or stat.nlink != 1) return error.UnsafeCorpusPath;
                // The requested publication replaces exactly this leaf.
                if (kind == entry.kind and std.mem.eql(u8, key, entry.key)) continue;
                if (slots == 0 or stat.size > remaining or stat.size > store.limits.max_entry_bytes) return error.CorpusLimit;
                slots -= 1;
                remaining -= @intCast(stat.size);
            }
            try verifyTarget(io, base, name, target);
        }
    }

    fn publish(store: Store, io: Io, base: Dir, name: []const u8, target: Target, entry: corpus.StoredEntry) Error!void {
        const stage = try createStage(io, target.dir, store.operations);
        defer stage.file.close(io);
        var published = false;
        defer if (!published) cleanupStage(io, target.dir, stage);
        stage.file.writeStreamingAll(io, entry.text) catch |err| return ioError(err);
        stage.file.sync(io) catch |err| return ioError(err);
        const staged = stage.file.stat(io) catch |err| return ioError(err);
        const before = (try namedStat(io, target.dir, &stage.name)) orelse return error.CorpusChanged;
        if (!guarded_file.sameFile(staged, before) or staged.size != entry.text.len) return error.CorpusChanged;
        if (try namedStat(io, target.dir, entry.key)) |previous| {
            if (previous.kind != .file or previous.nlink != 1) return error.UnsafeCorpusPath;
        }
        try verifyTarget(io, base, name, target);

        // Once the staged file replaces its stable key, cancellation must not
        // tear publication away from the following integrity check and syncs.
        try io.checkCancel();
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        target.dir.rename(&stage.name, target.dir, entry.key, io) catch |err| return ioError(err);
        published = true;
        const final = (namedStat(io, target.dir, entry.key) catch return error.CorpusCommitUncertain) orelse return error.CorpusCommitUncertain;
        if (!guarded_fs.sameMoved(staged, final)) return error.CorpusCommitUncertain;
        verifyTarget(io, base, name, target) catch return error.CorpusCommitUncertain;
        store.operations.sync(store.operations.context, io, target.dir) catch return error.CorpusCommitUncertain;
        store.operations.sync(store.operations.context, io, base) catch return error.CorpusCommitUncertain;
    }

    fn root(store: Store, kind: corpus.Kind) Dir {
        return if (kind == .Failure) store.failures else store.inputs;
    }
};

const Target = struct { dir: Dir, inode: File.INode };
const Stage = struct { name: StageName, file: File };

fn openTarget(io: Io, base: Dir, name: []const u8, create: bool) Error!?Target {
    const first = try namedStat(io, base, name);
    if (first) |stat| {
        if (stat.kind != .directory) return error.UnsafeCorpusPath;
    } else {
        if (!create) return null;
        base.createDir(io, name, .fromMode(0o700)) catch |err| switch (err) {
            error.PathAlreadyExists => {},
            else => return ioError(err),
        };
    }
    const expected = first orelse (try namedStat(io, base, name)) orelse return error.CorpusChanged;
    if (expected.kind != .directory) return error.UnsafeCorpusPath;
    const handle = base.openDir(io, name, .{ .follow_symlinks = false, .iterate = true }) catch |err| return ioError(err);
    errdefer handle.close(io);
    const opened = handle.stat(io) catch |err| return ioError(err);
    if (opened.kind != .directory or opened.inode != expected.inode) return error.CorpusChanged;
    const target: Target = .{ .dir = handle, .inode = opened.inode };
    try verifyTarget(io, base, name, target);
    return target;
}

fn verifyTarget(io: Io, base: Dir, name: []const u8, target: Target) Error!void {
    const stat = (try namedStat(io, base, name)) orelse return error.CorpusChanged;
    if (stat.kind != .directory or stat.inode != target.inode) return error.CorpusChanged;
}

fn namedStat(io: Io, directory: Dir, name: []const u8) Error!?File.Stat {
    return directory.statFile(io, name, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => null,
        else => return ioError(err),
    };
}

fn list(allocator: Allocator, io: Io, directory: Dir, budget: *usize, capacity: usize) Error!std.ArrayList([]const u8) {
    var result: std.ArrayList([]const u8) = .empty;
    errdefer {
        for (result.items) |key| allocator.free(key);
        result.deinit(allocator);
    }
    var items = directory.iterate();
    while (items.next(io) catch |err| return ioError(err)) |item| {
        if (budget.* == 0) return error.CorpusLimit;
        budget.* -= 1;
        if (std.mem.endsWith(u8, item.name, temp_suffix)) continue;
        if (result.items.len == capacity) return error.CorpusLimit;
        try validateComponent(item.name);
        try result.ensureUnusedCapacity(allocator, 1);
        result.appendAssumeCapacity(try allocator.dupe(u8, item.name));
    }
    return result;
}

fn lessThan(_: void, first: []const u8, second: []const u8) bool {
    return canonical.utf16LessThan(first, second);
}

fn createStage(io: Io, directory: Dir, operations: Operations) Error!Stage {
    for (0..6) |_| {
        var random: [16]u8 = undefined;
        try operations.nonce(operations.context, io, &random);
        const name: StageName = ".smthrs-".* ++ std.fmt.bytesToHex(random, .lower) ++ temp_suffix.*;
        const file = directory.createFile(io, &name, .{
            .read = true,
            .exclusive = true,
            .permissions = .fromMode(0o600),
        }) catch |err| switch (err) {
            error.PathAlreadyExists, error.SymLinkLoop => continue,
            else => return ioError(err),
        };
        return .{ .name = name, .file = file };
    }
    return error.CorpusChanged;
}

fn cleanupStage(io: Io, directory: Dir, stage: Stage) void {
    const protection = io.swapCancelProtection(.blocked);
    defer _ = io.swapCancelProtection(protection);
    const stat = stage.file.stat(io) catch |err| {
        std.log.warn("fuzz corpus staging inspection failed with {s}", .{@errorName(err)});
        return;
    };
    guarded_fs.removeFile(io, directory, &stage.name, stat) catch |err| {
        std.log.warn("fuzz corpus staging cleanup failed with {s}", .{@errorName(err)});
    };
}

fn validateComponent(name: []const u8) Error!void {
    if (name.len == 0 or name.len > max_component_bytes or
        std.mem.findAny(u8, name, "/\\\x00") != null or
        std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..") or
        !std.unicode.utf8ValidateSlice(name)) return error.InvalidCorpusPath;
}

fn supported(io: Io) Error!void {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.UnsupportedCorpusFilesystem;
    try io.checkCancel();
}

fn nativeNonce(_: ?*anyopaque, io: Io, buffer: *[16]u8) Error!void {
    io.randomSecure(buffer) catch |err| return ioError(err);
}

fn nativeSync(_: ?*anyopaque, io: Io, directory: Dir) Error!void {
    const operations: guarded_fs.Operations = .{};
    operations.sync(operations.context, io, directory) catch |err| return fileError(err);
}

fn ioError(err: anyerror) Error {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        error.FileNotFound => error.CorpusChanged,
        error.NotDir, error.SymLinkLoop, error.IsDir => error.UnsafeCorpusPath,
        error.FileLocksUnsupported => error.UnsupportedCorpusFilesystem,
        else => error.CorpusIo,
    };
}

fn fileError(err: guarded_fs.Error) Error {
    return switch (err) {
        error.UnsafeFixturePath => error.UnsafeCorpusPath,
        error.FixtureChanged => error.CorpusChanged,
        error.FixtureFileLimit => error.CorpusLimit,
        error.UnsupportedFixtureFilesystem => error.UnsupportedCorpusFilesystem,
        else => ioError(err),
    };
}

fn fuzzError(err: Error) corpus.FuzzError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        else => error.Corpus,
    };
}

test {
    _ = @import("corpus_directory_conformance.zig");
}
