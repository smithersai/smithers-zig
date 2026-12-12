//! File-backed recorded fixtures using the pinned FixtureStore wire format.
const std = @import("std");
const recorded = @import("recorded_model.zig");
const file = @import("recorded_file.zig");
const fs = @import("recorded_store_fs.zig");
const scopes = @import("../scope.zig");
const model_failure = @import("../model/failure.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const File = Io.File;
const Error = fs.Error;

const stage_prefix = ".smthrs-fixture-";
const lock_suffix = ".lock";
const checkpoint_leaf = "fixture.tmp";
const journal_leaf = "journal";
const max_stage_attempts = 16;

/// A writer holds its private lock directory from the first successful append
/// until flush/close. A terminated process leaves that lock for its owner to
/// inspect. Callers must keep the borrowed parent directory open and prevent
/// unrelated processes from renaming an active writer's private directories.
/// Keep the store at a stable address while a scope owns it.
pub const Store = struct {
    allocator: Allocator,
    io: Io,
    directory: Dir,
    name_bytes: [file.max_name_bytes]u8 = undefined,
    name_len: usize,
    options: Options,
    mutex: Io.Mutex = .init,
    lock: ?fs.ScopeDir = null,
    closed: bool = false,

    pub const Operations = fs.Operations;
    pub const Move = fs.Move;
    pub const Options = struct {
        read: file.Options = .{},
        operations: Operations = .{},
    };

    /// Admit the existing fixture without acquiring a writer lock or writing.
    pub fn init(allocator: Allocator, io: Io, directory: Dir, basename: []const u8, options: Options) Error!Store {
        if (try file.load(allocator, io, directory, basename, options.read)) |existing| {
            var owned = existing;
            owned.deinit();
        }
        var store: Store = .{ .allocator = allocator, .io = io, .directory = directory, .name_len = basename.len, .options = options };
        @memcpy(store.name_bytes[0..basename.len], basename);
        return store;
    }

    /// Returns an independently owned replay snapshot. Same-store reads wait
    /// for in-progress appends and can observe the durable image after a flush.
    pub fn load(store: *Store, allocator: Allocator) Error!?recorded.Fixture {
        store.mutex.lockUncancelable(store.io);
        defer store.mutex.unlock(store.io);
        if (store.closed) return error.FixtureClosed;
        return file.load(allocator, store.io, store.directory, store.name(), store.options.read);
    }

    /// Append and synchronize one validated JSON-line record. If a write or
    /// sync reports FixtureCommitUncertain, inspect load before resubmitting.
    pub fn append(store: *Store, call: recorded.RecordedCall) Error!void {
        store.mutex.lockUncancelable(store.io);
        defer store.mutex.unlock(store.io);
        if (store.closed) return error.FixtureClosed;
        try store.io.checkCancel();
        const protection = store.io.swapCancelProtection(.blocked);
        defer _ = store.io.swapCancelProtection(protection);
        store.appendGuarded(call) catch |err| {
            try store.release();
            return err;
        };
    }

    /// Durably replace the base before retiring the journal. Releases the
    /// writer lock even on error. A replay-only store has nothing to publish.
    pub fn flush(store: *Store) Error!void {
        store.mutex.lockUncancelable(store.io);
        defer store.mutex.unlock(store.io);
        if (store.closed) return error.FixtureClosed;
        try store.io.checkCancel();
        return store.flushGuarded();
    }

    pub fn close(store: *Store) Error!void {
        store.mutex.lockUncancelable(store.io);
        defer store.mutex.unlock(store.io);
        if (store.closed) return;
        store.closed = true;
        return store.flushGuarded();
    }

    pub fn bindScope(store: *Store, scope: *scopes.Scope) anyerror!void {
        try scope.addFinalizerExit(.{ .context = store, .run = closeFinalizer });
    }

    fn closeFinalizer(context: ?*anyopaque, _: Io, _: scopes.Exit) anyerror!void {
        const store: *Store = @ptrCast(@alignCast(context.?));
        try store.close();
    }

    fn name(store: *const Store) []const u8 {
        return store.name_bytes[0..store.name_len];
    }

    fn withSuffix(store: *const Store, scratch: *[file.max_name_bytes]u8, suffix: []const u8) []const u8 {
        @memcpy(scratch[0..store.name_len], store.name());
        @memcpy(scratch[store.name_len..][0..suffix.len], suffix);
        return scratch[0 .. store.name_len + suffix.len];
    }

    fn acquire(store: *Store) Error!void {
        if (store.lock != null) return store.checkLock();
        var scratch: [file.max_name_bytes]u8 = undefined;
        const lock_name = store.withSuffix(&scratch, lock_suffix);
        store.lock = try fs.createPrivate(store.io, store.directory, lock_name);
        try store.sync(store.directory);
    }

    fn checkLock(store: *const Store) Error!void {
        var scratch: [file.max_name_bytes]u8 = undefined;
        const lock_name = store.withSuffix(&scratch, lock_suffix);
        const lock = store.lock orelse return error.FixtureLockUncertain;
        fs.checkDirectory(store.io, store.directory, lock_name, lock) catch return error.FixtureLockUncertain;
    }

    fn release(store: *Store) Error!void {
        const lock = store.lock orelse return;
        store.lock = null;
        defer lock.dir.close(store.io);
        var scratch: [file.max_name_bytes]u8 = undefined;
        const lock_name = store.withSuffix(&scratch, lock_suffix);
        fs.removeDirectory(store.io, store.directory, lock_name, lock.stat) catch return error.FixtureLockUncertain;
        store.sync(store.directory) catch return error.FixtureLockUncertain;
    }

    fn appendGuarded(store: *Store, call: recorded.RecordedCall) Error!void {
        const io = store.io;
        const allocator = store.allocator;
        const options = store.options.read;
        try store.acquire();
        const image = try file.capture(allocator, io, store.directory, store.name(), options);
        defer image.deinit(allocator);
        const index = count: {
            const current = try file.decodeImage(allocator, io, file.content(image.base), file.content(image.journal), options);
            defer drop(current);
            break :count if (current) |fixture| fixture.calls.len else 0;
        };
        if (index == options.fixture.max_calls) return error.InvalidFixture;
        const line = encoded: {
            var single = try recorded.Fixture.init(allocator, &.{call}, options.fixture);
            defer single.deinit();
            break :encoded try encodeLine(allocator, index, single.calls[0]);
        };
        defer allocator.free(line);

        const previous = file.content(image.journal) orelse "";
        const end = if (std.mem.findScalarLast(u8, previous, '\n')) |last| last + 1 else 0;
        const base_size = if (image.base) |part| part.bytes.len else 0;
        const budget = options.max_input_bytes - base_size;
        if (end > budget or line.len > budget - end) return error.FixtureFileLimit;
        const proposed = try allocator.alloc(u8, end + line.len);
        defer allocator.free(proposed);
        @memcpy(proposed[0..end], previous[0..end]);
        @memcpy(proposed[end..], line);
        {
            var checked = (try file.decodeImage(allocator, io, file.content(image.base), proposed, options)) orelse return error.InvalidFixture;
            defer checked.deinit();
            if (checked.calls.len != index + 1) return error.InvalidFixtureJournal;
        }

        try store.checkLock();
        try fs.checkFile(io, store.directory, store.name(), observed(image.base));
        var scratch: [file.max_name_bytes]u8 = undefined;
        const journal_name = store.withSuffix(&scratch, file.journal_suffix);
        const journal = try fs.openWriter(io, store.directory, journal_name, observed(image.journal));
        defer journal.close(io);
        if (end != previous.len) journal.setLength(io, end) catch return error.FixtureWriteFailed;
        const ops = store.options.operations;
        ops.write(ops.context, io, journal, line, end) catch return error.FixtureCommitUncertain;
        journal.sync(io) catch return error.FixtureCommitUncertain;
        store.sync(store.directory) catch return error.FixtureCommitUncertain;
        try verifyLine(io, journal, end, line);
        const final = fs.statFile(io, journal) catch return error.FixtureCommitUncertain;
        if (final.size != proposed.len) return error.FixtureCommitUncertain;
        fs.checkFile(io, store.directory, journal_name, final) catch return error.FixtureCommitUncertain;
        fs.checkFile(io, store.directory, store.name(), observed(image.base)) catch return error.FixtureCommitUncertain;
        store.checkLock() catch return error.FixtureCommitUncertain;
    }

    fn flushGuarded(store: *Store) Error!void {
        if (store.lock == null) return;
        const protection = store.io.swapCancelProtection(.blocked);
        defer _ = store.io.swapCancelProtection(protection);
        store.checkpoint() catch |err| {
            try store.release();
            return err;
        };
        try store.release();
    }

    fn checkpoint(store: *Store) Error!void {
        const allocator = store.allocator;
        const io = store.io;
        const options = store.options.read;
        try store.checkLock();
        const image = try file.capture(allocator, io, store.directory, store.name(), options);
        defer image.deinit(allocator);
        const bytes = encoded: {
            var snapshot = (try file.decodeImage(allocator, io, file.content(image.base), file.content(image.journal), options)) orelse return error.InvalidFixture;
            defer snapshot.deinit();
            break :encoded try encodeCheckpoint(allocator, snapshot.calls);
        };
        defer allocator.free(bytes);
        // After publication, the previous journal can remain on disk until
        // the checkpoint is durable. Validate that recoverable overlap too.
        var checked = (try file.decodeImage(allocator, io, bytes, file.content(image.journal), options)) orelse return error.InvalidFixture;
        checked.deinit();
        const stage = try store.createStage();
        const stage_dir = stage.pinned.dir;
        defer stage_dir.close(io);
        var candidate_inode: ?File.INode = null;
        var discard = true;
        defer if (discard) {
            store.discardStage(stage, candidate_inode) catch |err| {
                std.log.warn("fixture checkpoint preparation cleanup failed with {s}", .{@errorName(err)});
            };
        };
        const candidate = try store.prepareCheckpoint(stage, bytes, &candidate_inode);
        var scratch: [file.max_name_bytes]u8 = undefined;
        const journal_name = store.withSuffix(&scratch, file.journal_suffix);
        try store.checkLock();
        try fs.checkDirectory(io, store.directory, &stage.name, stage.pinned);
        try fs.checkFile(io, store.directory, store.name(), observed(image.base));
        try fs.checkFile(io, store.directory, journal_name, observed(image.journal));
        try fs.checkFile(io, stage_dir, checkpoint_leaf, candidate);
        try store.move(stage_dir, checkpoint_leaf, store.directory, store.name(), if (image.base == null) .no_replace else .exchange);
        discard = false;

        const published = store.verifyMoved(store.directory, store.name(), .{ .bytes = bytes, .stat = candidate }) catch return error.FixtureCommitUncertain;
        const old = if (image.base) |base| store.verifyMoved(stage_dir, checkpoint_leaf, base) catch {
            fs.checkFile(io, store.directory, store.name(), published) catch return error.FixtureCommitUncertain;
            store.move(stage_dir, checkpoint_leaf, store.directory, store.name(), .exchange) catch return error.FixtureCommitUncertain;
            store.sync(stage_dir) catch return error.FixtureCommitUncertain;
            store.sync(store.directory) catch return error.FixtureCommitUncertain;
            discard = true;
            return error.FixtureChanged;
        } else null;
        store.sync(stage_dir) catch return error.FixtureCommitUncertain;
        store.sync(store.directory) catch return error.FixtureCommitUncertain;
        fs.checkFile(io, store.directory, store.name(), published) catch return error.FixtureCommitUncertain;
        if (image.journal) |journal| {
            store.retireJournal(stage_dir, journal_name, journal) catch return error.FixtureCommitUncertain;
        }
        if (old) |previous| fs.removeFile(io, stage_dir, checkpoint_leaf, previous) catch return error.FixtureCommitUncertain;
        store.sync(stage_dir) catch return error.FixtureCommitUncertain;
        fs.removeDirectory(io, store.directory, &stage.name, stage.pinned.stat) catch return error.FixtureCommitUncertain;
        store.sync(store.directory) catch return error.FixtureCommitUncertain;
    }

    fn retireJournal(store: *Store, stage: Dir, journal_name: []const u8, journal: file.Captured) Error!void {
        const io = store.io;
        try store.checkLock();
        try fs.checkFile(io, store.directory, journal_name, journal.stat);
        try store.move(store.directory, journal_name, stage, journal_leaf, .no_replace);
        const prior = store.verifyMoved(stage, journal_leaf, journal) catch {
            try store.move(stage, journal_leaf, store.directory, journal_name, .no_replace);
            try store.sync(store.directory);
            try store.sync(stage);
            return error.FixtureChanged;
        };
        try store.sync(store.directory);
        try store.sync(stage);
        try fs.removeFile(io, stage, journal_leaf, prior);
    }

    fn prepareCheckpoint(store: *Store, stage: Stage, bytes: []const u8, inode: *?File.INode) Error!File.Stat {
        const io = store.io;
        const dir = stage.pinned.dir;
        const fd = try fs.openWriter(io, dir, checkpoint_leaf, null);
        defer fd.close(io);
        const initial = try fs.statFile(io, fd);
        inode.* = initial.inode;
        const ops = store.options.operations;
        try ops.write(ops.context, io, fd, bytes, 0);
        fd.sync(io) catch return error.FixtureWriteFailed;
        const candidate = try fs.statFile(io, fd);
        if (candidate.inode != initial.inode or candidate.size != bytes.len) return error.FixtureChanged;
        try fs.checkFile(io, dir, checkpoint_leaf, candidate);
        _ = try store.verifyMoved(dir, checkpoint_leaf, .{ .bytes = bytes, .stat = candidate });
        try store.sync(dir);
        try store.sync(store.directory);
        return candidate;
    }

    fn verifyMoved(store: *Store, dir: Dir, file_name: []const u8, expected: file.Captured) Error!File.Stat {
        const entry = try fs.optionalStat(store.io, dir, file_name) orelse return error.FixtureChanged;
        if (!fs.sameMoved(expected.stat, entry)) return error.FixtureChanged;
        var remaining = expected.bytes.len;
        const seen = (try file.readOptional(store.allocator, store.io, dir, file_name, &remaining, store.options.read.open_regular)) orelse return error.FixtureChanged;
        defer store.allocator.free(seen.bytes);
        if (!fs.sameMoved(expected.stat, seen.stat) or !std.mem.eql(u8, expected.bytes, seen.bytes)) return error.FixtureChanged;
        return seen.stat;
    }

    fn sync(store: *const Store, dir: Dir) Error!void {
        const operations = store.options.operations;
        return operations.sync(operations.context, store.io, dir);
    }

    fn move(store: *const Store, from: Dir, source: []const u8, to: Dir, target: []const u8, how: Move) Error!void {
        const operations = store.options.operations;
        return operations.move(operations.context, store.io, from, source, to, target, how);
    }

    fn createStage(store: *Store) Error!Stage {
        for (0..max_stage_attempts) |_| {
            var bytes: [16]u8 = undefined;
            try store.io.randomSecure(&bytes);
            const key = stage_prefix.* ++ std.fmt.bytesToHex(bytes, .lower);
            const dir = fs.createPrivate(store.io, store.directory, &key) catch |err| switch (err) {
                error.FixtureLocked => continue,
                else => return err,
            };
            return .{ .pinned = dir, .name = key };
        }
        return error.FixtureWriteFailed;
    }

    fn discardStage(store: *Store, stage: Stage, candidate_inode: ?File.INode) Error!void {
        try fs.checkDirectory(store.io, store.directory, &stage.name, stage.pinned);
        if (try fs.optionalStat(store.io, stage.pinned.dir, checkpoint_leaf)) |entry| {
            const expected = candidate_inode orelse return error.FixtureChanged;
            if (entry.inode != expected) return error.FixtureChanged;
            try fs.removeFile(store.io, stage.pinned.dir, checkpoint_leaf, entry);
        }
        try fs.removeDirectory(store.io, store.directory, &stage.name, stage.pinned.stat);
        try store.sync(store.directory);
    }
};

const Stage = struct {
    pinned: fs.ScopeDir,
    name: [stage_prefix.len + 32]u8,
};

fn observed(part: ?file.Captured) ?File.Stat {
    return if (part) |capture| capture.stat else null;
}

fn verifyLine(io: Io, fd: File, offset: usize, expected: []const u8) Error!void {
    var scratch: [4096]u8 = undefined;
    var cursor: usize = 0;
    while (cursor < expected.len) {
        const buffer = scratch[0..@min(scratch.len, expected.len - cursor)];
        const n = fd.readPositional(io, &.{buffer}, offset + cursor) catch return error.FixtureCommitUncertain;
        if (n == 0 or !std.mem.eql(u8, buffer[0..n], expected[cursor..][0..n])) return error.FixtureCommitUncertain;
        cursor += n;
    }
}

fn drop(current: ?recorded.Fixture) void {
    if (current) |fixture| {
        var owned = fixture;
        owned.deinit();
    }
}

const EncodedCall = struct {
    call: recorded.Call,

    pub fn jsonStringify(input: EncodedCall, writer: *std.json.Stringify) std.Io.Writer.Error!void {
        const call = input.call;
        try writer.beginObject();
        try writer.objectField("request");
        try writer.print("{s}", .{call.request});
        try writer.objectField("model");
        try writer.write(call.model);
        try writer.objectField("events");
        try writer.write(call.events);
        if (call.failure) |failure| {
            try writer.objectField("failure");
            try writer.beginObject();
            const projected = failure.wire();
            inline for (@typeInfo(model_failure.ModelError.Wire).@"struct".field_names) |name| {
                const value = @field(projected, name);
                if (@typeInfo(@TypeOf(value)) == .optional) {
                    if (value) |present| {
                        try writer.objectField(name);
                        try writer.write(present);
                    }
                } else {
                    try writer.objectField(name);
                    try writer.write(value);
                }
            }
            try writer.endObject();
        }
        try writer.endObject();
    }
};

fn encodeLine(allocator: Allocator, index: usize, call: recorded.Call) Error![]u8 {
    var output: Io.Writer.Allocating = .init(allocator);
    defer output.deinit();
    var json: std.json.Stringify = .{ .writer = &output.writer };
    json.write(.{ .index = index, .call = EncodedCall{ .call = call } }) catch return error.OutOfMemory;
    output.writer.writeByte('\n') catch return error.OutOfMemory;
    return output.toOwnedSlice();
}

fn encodeCheckpoint(allocator: Allocator, calls: []const recorded.Call) Error![]u8 {
    var output: Io.Writer.Allocating = .init(allocator);
    defer output.deinit();
    var json: std.json.Stringify = .{ .writer = &output.writer, .options = .{ .whitespace = .indent_2 } };
    json.beginObject() catch return error.OutOfMemory;
    json.objectField("calls") catch return error.OutOfMemory;
    json.beginArray() catch return error.OutOfMemory;
    for (calls) |call| json.write(EncodedCall{ .call = call }) catch return error.OutOfMemory;
    json.endArray() catch return error.OutOfMemory;
    json.endObject() catch return error.OutOfMemory;
    output.writer.writeByte('\n') catch return error.OutOfMemory;
    return output.toOwnedSlice();
}

test {
    _ = @import("recorded_store_conformance.zig");
}
