//! The repository object and compare-and-swap ref contract used by publishing flows.
const std = @import("std");
const crypto = @import("crypto.zig");

const Allocator = std.mem.Allocator;
pub const error_tag = "@smthrs/jj/RepositoryError";
pub const RepositoryErrorCode = enum { unsupported, conflict, not_found, invalid, unavailable };
pub const RepositoryError = Allocator.Error || std.Io.Cancelable || error{ Unsupported, Conflict, NotFound, Invalid, Unavailable };

pub const ObjectId = struct {
    bytes: [20]u8,

    pub fn parse(value: []const u8) RepositoryError!ObjectId {
        if (value.len != 40 or !isHex(value)) return error.Invalid;
        var id: ObjectId = undefined;
        _ = std.fmt.hexToBytes(&id.bytes, value) catch return error.Invalid;
        return id;
    }

    pub fn text(id: ObjectId) [40]u8 {
        return std.fmt.bytesToHex(id.bytes, .lower);
    }
};

pub const empty_tree: ObjectId = .{ .bytes = .{
    0x4b, 0x82, 0x5d, 0xc6, 0x42, 0xcb, 0x6e, 0xb9, 0xa0, 0x60,
    0xe5, 0x4b, 0xf8, 0xd6, 0x92, 0x88, 0xfb, 0xee, 0x49, 0x04,
} };

pub const Mode = enum {
    @"100644",
    @"100755",
    @"120000",
    @"040000",
    @"160000",

    fn wire(mode: Mode) []const u8 {
        return if (mode == .@"040000") "40000" else @tagName(mode);
    }
};

pub const TreeEntry = struct { name: []const u8, mode: Mode, oid: ObjectId };
pub const Person = struct { name: []const u8, email: []const u8, seconds: u64 };
pub const CommitObject = struct {
    tree: ObjectId,
    parents: []const ObjectId,
    author: Person,
    committer: Person,
    message: []const u8,
};
pub const CommitHeader = struct {
    oid: []const u8,
    tree: ObjectId,
    parents: []const ObjectId,
    message: []const u8,
};
pub const RefValue = struct { ref: []const u8, oid: ?ObjectId };
pub const RefUpdate = struct { ref: []const u8, before: ?ObjectId, after: ?ObjectId };
pub const RefTransaction = struct { operation: []const u8, updates: []const RefUpdate };
pub const max_ref_updates = 25;
pub const RefValues = struct {
    entries: [max_ref_updates]RefValue = undefined,
    len: usize = 0,

    pub fn slice(values: *const RefValues) []const RefValue {
        return values.entries[0..values.len];
    }
};

/// Conflict names borrow the corresponding input names, in transaction order.
pub const RefConflicts = struct {
    names: [max_ref_updates][]const u8 = undefined,
    len: usize = 0,

    pub fn slice(conflicts: *const RefConflicts) []const []const u8 {
        return conflicts.names[0..conflicts.len];
    }
};

/// Object reads return immutable views. Their lifetime is owned by the adapter.
pub const Repository = struct {
    context: ?*anyopaque,
    readBlob: *const fn (?*anyopaque, std.Io, ObjectId) RepositoryError![]const u8,
    writeBlob: *const fn (?*anyopaque, std.Io, []const u8) RepositoryError!ObjectId,
    readTree: *const fn (?*anyopaque, std.Io, ObjectId) RepositoryError![]const TreeEntry,
    writeTree: *const fn (?*anyopaque, std.Io, []const TreeEntry) RepositoryError!ObjectId,
    readCommit: *const fn (?*anyopaque, std.Io, []const u8) RepositoryError!CommitHeader,
    writeCommit: *const fn (?*anyopaque, std.Io, CommitObject) RepositoryError!ObjectId,
    readRefs: *const fn (?*anyopaque, std.Io, []const []const u8) RepositoryError!RefValues,
    updateRefs: *const fn (?*anyopaque, std.Io, RefTransaction, *RefConflicts) RepositoryError!void,
};

pub const ObjectKind = enum { blob, tree, commit };

pub fn hashObject(digester: crypto.Digest, kind: ObjectKind, bytes: []const u8) RepositoryError!ObjectId {
    var header: [32]u8 = undefined;
    const prefix = std.fmt.bufPrint(&header, "{s} {d}\x00", .{ @tagName(kind), bytes.len }) catch return error.Invalid;
    const hash = digester.sha1_fn(digester.context, prefix, bytes) catch return error.Unavailable;
    return .{ .bytes = hash };
}

pub fn hashBlob(digester: crypto.Digest, bytes: []const u8) RepositoryError!ObjectId {
    if (!std.unicode.utf8ValidateSlice(bytes)) return error.Invalid;
    return hashObject(digester, .blob, bytes);
}

pub fn hashTree(allocator: Allocator, digester: crypto.Digest, entries: []const TreeEntry) RepositoryError!ObjectId {
    const body = try encodeTree(allocator, entries);
    defer allocator.free(body);
    return hashObject(digester, .tree, body);
}

pub fn encodeTree(allocator: Allocator, entries: []const TreeEntry) RepositoryError![]u8 {
    const sorted = try allocator.dupe(TreeEntry, entries);
    defer allocator.free(sorted);
    try sortEntries(allocator, sorted);
    return encodeSorted(allocator, sorted);
}

fn sortEntries(allocator: Allocator, entries: []TreeEntry) RepositoryError!void {
    var names: std.StringHashMapUnmanaged(void) = .empty;
    defer names.deinit(allocator);
    for (entries) |entry| {
        if (!isEntryName(entry.name)) return error.Invalid;
        const slot = try names.getOrPut(allocator, entry.name);
        if (slot.found_existing) return error.Invalid;
    }
    std.mem.sortUnstable(TreeEntry, entries, {}, treeLessThan);
}

fn treeLessThan(_: void, lhs: TreeEntry, rhs: TreeEntry) bool {
    const count = @min(lhs.name.len, rhs.name.len);
    const order = std.mem.order(u8, lhs.name[0..count], rhs.name[0..count]);
    if (order != .eq) return order == .lt;
    const l: u8 = if (count < lhs.name.len) lhs.name[count] else if (lhs.mode == .@"040000") '/' else 0;
    const r: u8 = if (count < rhs.name.len) rhs.name[count] else if (rhs.mode == .@"040000") '/' else 0;
    return l < r;
}

fn encodeSorted(allocator: Allocator, entries: []const TreeEntry) RepositoryError![]u8 {
    var size: usize = 0;
    for (entries) |entry| {
        const len = entry.mode.wire().len + entry.name.len + 2 + entry.oid.bytes.len;
        size = std.math.add(usize, size, len) catch return error.OutOfMemory;
    }
    const body = try allocator.alloc(u8, size);
    var writer = std.Io.Writer.fixed(body);
    errdefer allocator.free(body);
    for (entries) |entry| {
        writer.print("{s} {s}\x00", .{ entry.mode.wire(), entry.name }) catch return error.Invalid;
        writer.writeAll(&entry.oid.bytes) catch return error.Invalid;
    }
    return body;
}

pub fn encodeCommit(allocator: Allocator, commit: CommitObject) RepositoryError![]u8 {
    if (!isPerson(commit.author) or !isPerson(commit.committer) or !std.unicode.utf8ValidateSlice(commit.message))
        return error.Invalid;
    var buffer = std.Io.Writer.Allocating.init(allocator);
    defer buffer.deinit();
    const writer = &buffer.writer;
    writer.print("tree {s}\n", .{commit.tree.text()}) catch return error.OutOfMemory;
    for (commit.parents) |parent| writer.print("parent {s}\n", .{parent.text()}) catch return error.OutOfMemory;
    writePerson(writer, "author", commit.author) catch return error.OutOfMemory;
    writePerson(writer, "committer", commit.committer) catch return error.OutOfMemory;
    writer.writeByte('\n') catch return error.OutOfMemory;
    writer.writeAll(commit.message) catch return error.OutOfMemory;
    return buffer.toOwnedSlice();
}

fn writePerson(writer: *std.Io.Writer, field: []const u8, person: Person) std.Io.Writer.Error!void {
    try writer.print("{s} {s} <{s}> {d} +0000\n", .{ field, person.name, person.email, person.seconds });
}

pub fn hashCommit(allocator: Allocator, digester: crypto.Digest, commit: CommitObject) RepositoryError!ObjectId {
    const bytes = try encodeCommit(allocator, commit);
    defer allocator.free(bytes);
    return hashObject(digester, .commit, bytes);
}

pub fn requireAnswer(expected: ObjectId, answered: ObjectId) RepositoryError!ObjectId {
    if (!std.meta.eql(expected, answered)) return error.Invalid;
    return expected;
}

pub fn isRefName(ref: []const u8) bool {
    if (ref.len > 255 or !std.mem.startsWith(u8, ref, "refs/") or
        std.mem.find(u8, ref, "..") != null or std.mem.endsWith(u8, ref, ".")) return false;
    var segments = std.mem.splitScalar(u8, ref[5..], '/');
    var count: usize = 0;
    while (segments.next()) |segment| {
        if (segment.len == 0 or segment[0] == '.' or std.mem.endsWith(u8, segment, ".lock")) return false;
        for (segment) |c| if (!isNameByte(c)) return false;
        count += 1;
    }
    return count >= 2;
}

pub fn isRevision(revision: []const u8) bool {
    return revision.len >= 4 and revision.len <= 40 and isHex(revision);
}

fn isHex(value: []const u8) bool {
    for (value) |c| switch (c) {
        '0'...'9', 'a'...'f' => {},
        else => return false,
    };
    return true;
}

fn isNameByte(c: u8) bool {
    return std.ascii.isAlphanumeric(c) or c == '.' or c == '_' or c == '-';
}

fn isEntryName(name: []const u8) bool {
    if (name.len == 0 or name.len > 255 * 3 or std.mem.findAny(u8, name, "/\x00") != null or
        std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) return false;
    const view = std.unicode.Utf8View.init(name) catch return false;
    var it = view.iterator();
    var count: usize = 0;
    while (it.nextCodepoint()) |point| count += if (point > 0xffff) @as(usize, 2) else 1;
    return count <= 255;
}

fn isPerson(person: Person) bool {
    return person.name.len != 0 and person.seconds <= (1 << 53) - 1 and
        isSignatureText(person.name) and isSignatureText(person.email);
}

fn isSignatureText(text: []const u8) bool {
    if (std.mem.findAny(u8, text, "<>\n\x00") != null) return false;
    const view = std.unicode.Utf8View.init(text) catch return false;
    var it = view.iterator();
    const first = it.nextCodepoint() orelse return true;
    if (isSpace(first)) return false;
    var last = first;
    while (it.nextCodepoint()) |point| last = point;
    return !isSpace(last);
}

fn isSpace(point: u21) bool {
    return switch (point) {
        0x09...0x0d, 0x20, 0xa0, 0x1680, 0x2000...0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff => true,
        else => false,
    };
}

fn validateRefs(names: []const []const u8) RepositoryError!void {
    if (names.len == 0 or names.len > max_ref_updates) return error.Invalid;
    for (names, 0..) |name, i| {
        if (!isRefName(name)) return error.Invalid;
        for (names[0..i]) |prior| if (std.mem.eql(u8, name, prior)) return error.Invalid;
    }
}

fn validateTransaction(transaction: RefTransaction) RepositoryError!void {
    if (transaction.operation.len == 0 or transaction.operation.len > 128 or
        transaction.updates.len > max_ref_updates) return error.Invalid;
    for (transaction.operation) |c| if (!isNameByte(c) and c != ':' and c != '/') return error.Invalid;
    var names: [max_ref_updates][]const u8 = undefined;
    for (transaction.updates, 0..) |update, i| names[i] = update.ref;
    return validateRefs(names[0..transaction.updates.len]);
}

pub const ShallowCommit = struct { id: []const u8, tree: ObjectId };

/// Owns immutable object data and an atomic ref namespace. Deinit requires exclusive access.
pub const Memory = struct {
    allocator: Allocator,
    digester: crypto.Digest,
    mutex: std.Io.Mutex = .init,
    blobs: std.AutoHashMapUnmanaged(ObjectId, []const u8) = .empty,
    trees: std.AutoHashMapUnmanaged(ObjectId, []const TreeEntry) = .empty,
    commits: std.StringHashMapUnmanaged(CommitHeader) = .empty,
    refs: std.StringHashMapUnmanaged(ObjectId) = .empty,

    pub fn init(allocator: Allocator, digester: crypto.Digest, commits: []const ShallowCommit) RepositoryError!Memory {
        var memory: Memory = .{ .allocator = allocator, .digester = digester };
        errdefer memory.deinit();
        for (commits) |commit| {
            if (!isRevision(commit.id) or memory.commits.contains(commit.id)) return error.Invalid;
            try memory.addCommit(commit.id, commit.tree, &.{}, "");
        }
        return memory;
    }

    pub fn deinit(memory: *Memory) void {
        const allocator = memory.allocator;
        var blobs = memory.blobs.valueIterator();
        while (blobs.next()) |blob| allocator.free(blob.*);
        memory.blobs.deinit(allocator);
        var trees = memory.trees.valueIterator();
        while (trees.next()) |tree| {
            for (tree.*) |entry| allocator.free(entry.name);
            allocator.free(tree.*);
        }
        memory.trees.deinit(allocator);
        var commits = memory.commits.valueIterator();
        while (commits.next()) |commit| {
            allocator.free(commit.oid);
            allocator.free(commit.parents);
            allocator.free(commit.message);
        }
        memory.commits.deinit(allocator);
        var refs = memory.refs.keyIterator();
        while (refs.next()) |name| allocator.free(name.*);
        memory.refs.deinit(allocator);
        memory.* = undefined;
    }

    pub fn service(memory: *Memory) Repository {
        return .{
            .context = memory,
            .readBlob = readBlob,
            .writeBlob = writeBlob,
            .readTree = readTree,
            .writeTree = writeTree,
            .readCommit = readCommit,
            .writeCommit = writeCommit,
            .readRefs = readRefs,
            .updateRefs = updateRefs,
        };
    }

    fn fromContext(context: ?*anyopaque) *Memory {
        return @ptrCast(@alignCast(context.?));
    }

    fn readBlob(context: ?*anyopaque, io: std.Io, id: ObjectId) RepositoryError![]const u8 {
        const memory = fromContext(context);
        try memory.mutex.lock(io);
        defer memory.mutex.unlock(io);
        return memory.blobs.get(id) orelse error.NotFound;
    }

    fn writeBlob(context: ?*anyopaque, io: std.Io, bytes: []const u8) RepositoryError!ObjectId {
        const memory = fromContext(context);
        const id = try hashBlob(memory.digester, bytes);
        try memory.mutex.lock(io);
        defer memory.mutex.unlock(io);
        if (memory.blobs.contains(id)) return id;
        const stored = try memory.allocator.dupe(u8, bytes);
        errdefer memory.allocator.free(stored);
        try memory.blobs.put(memory.allocator, id, stored);
        return id;
    }

    fn readTree(context: ?*anyopaque, io: std.Io, id: ObjectId) RepositoryError![]const TreeEntry {
        if (std.meta.eql(id, empty_tree)) return &.{};
        const memory = fromContext(context);
        try memory.mutex.lock(io);
        defer memory.mutex.unlock(io);
        return memory.trees.get(id) orelse error.NotFound;
    }

    fn haveTree(memory: *const Memory, id: ObjectId) bool {
        return std.meta.eql(id, empty_tree) or memory.trees.contains(id);
    }

    fn writeTree(context: ?*anyopaque, io: std.Io, entries: []const TreeEntry) RepositoryError!ObjectId {
        const memory = fromContext(context);
        if (entries.len == 0) return empty_tree;
        const allocator = memory.allocator;
        const sorted = try allocator.dupe(TreeEntry, entries);
        var retained = false;
        defer if (!retained) allocator.free(sorted);
        try sortEntries(allocator, sorted);
        const encoded = try encodeSorted(allocator, sorted);
        defer allocator.free(encoded);
        const id = try hashObject(memory.digester, .tree, encoded);

        try memory.mutex.lock(io);
        defer memory.mutex.unlock(io);
        for (sorted) |entry| switch (entry.mode) {
            .@"040000" => if (!memory.haveTree(entry.oid)) return error.Invalid,
            .@"160000" => {},
            else => if (!memory.blobs.contains(entry.oid)) return error.Invalid,
        };
        if (memory.trees.contains(id)) return id;
        var copied: usize = 0;
        errdefer for (sorted[0..copied]) |entry| allocator.free(entry.name);
        for (sorted) |*entry| {
            entry.name = try allocator.dupe(u8, entry.name);
            copied += 1;
        }
        try memory.trees.put(allocator, id, sorted);
        retained = true;
        return id;
    }

    fn readCommit(context: ?*anyopaque, io: std.Io, revision: []const u8) RepositoryError!CommitHeader {
        if (!isRevision(revision)) return error.Invalid;
        const memory = fromContext(context);
        try memory.mutex.lock(io);
        defer memory.mutex.unlock(io);
        if (memory.commits.get(revision)) |value| return value;
        var match: ?CommitHeader = null;
        var commits = memory.commits.valueIterator();
        while (commits.next()) |commit| {
            if (!std.mem.startsWith(u8, commit.oid, revision)) continue;
            if (match != null) return error.Invalid;
            match = commit.*;
        }
        return match orelse error.NotFound;
    }

    fn writeCommit(context: ?*anyopaque, io: std.Io, commit: CommitObject) RepositoryError!ObjectId {
        const memory = fromContext(context);
        const id = try hashCommit(memory.allocator, memory.digester, commit);
        const text = id.text();
        try memory.mutex.lock(io);
        defer memory.mutex.unlock(io);
        if (!memory.haveTree(commit.tree)) return error.Invalid;
        for (commit.parents) |parent| if (!memory.commits.contains(&parent.text())) return error.Invalid;
        if (!memory.commits.contains(&text)) try memory.addCommit(&text, commit.tree, commit.parents, commit.message);
        return id;
    }

    fn addCommit(memory: *Memory, id: []const u8, tree: ObjectId, parents: []const ObjectId, message: []const u8) RepositoryError!void {
        const allocator = memory.allocator;
        const key = try allocator.dupe(u8, id);
        errdefer allocator.free(key);
        const copies = try allocator.dupe(ObjectId, parents);
        errdefer allocator.free(copies);
        const content = try allocator.dupe(u8, message);
        errdefer allocator.free(content);
        try memory.commits.put(allocator, key, .{ .oid = key, .tree = tree, .parents = copies, .message = content });
    }

    fn readRefs(context: ?*anyopaque, io: std.Io, names: []const []const u8) RepositoryError!RefValues {
        try validateRefs(names);
        const memory = fromContext(context);
        try memory.mutex.lock(io);
        defer memory.mutex.unlock(io);
        var values: RefValues = .{ .len = names.len };
        for (names, values.entries[0..values.len]) |name, *entry| entry.* = .{ .ref = name, .oid = memory.refs.get(name) };
        return values;
    }

    fn updateRefs(context: ?*anyopaque, io: std.Io, transaction: RefTransaction, conflicts: *RefConflicts) RepositoryError!void {
        conflicts.len = 0;
        try validateTransaction(transaction);
        const memory = fromContext(context);
        const allocator = memory.allocator;
        try memory.mutex.lock(io);
        defer memory.mutex.unlock(io);
        const updates = transaction.updates;
        for (updates) |update| {
            if (std.meta.eql(memory.refs.get(update.ref), update.before)) continue;
            conflicts.names[conflicts.len] = update.ref;
            conflicts.len += 1;
        }
        if (conflicts.len != 0) return error.Conflict;
        for (updates) |update| if (update.after) |id| {
            if (!memory.haveTree(id) and !memory.blobs.contains(id) and !memory.commits.contains(&id.text()))
                return error.Invalid;
        };

        var new_names: [max_ref_updates]?[]const u8 = @splat(null);
        var inserts: u32 = 0;
        errdefer for (new_names[0..updates.len]) |name| if (name) |bytes| allocator.free(bytes);
        for (updates, new_names[0..updates.len]) |update, *new_name| {
            if (update.before == null and update.after != null) {
                new_name.* = try allocator.dupe(u8, update.ref);
                inserts += 1;
            }
        }
        try memory.refs.ensureUnusedCapacity(allocator, inserts);
        for (updates, new_names[0..updates.len]) |update, new_name| {
            if (new_name) |name| {
                memory.refs.putAssumeCapacity(name, update.after.?);
            } else if (update.after) |id| {
                memory.refs.getPtr(update.ref).?.* = id;
            } else if (memory.refs.fetchRemove(update.ref)) |old| {
                allocator.free(old.key);
            }
        }
    }
};

test "repository object hashes match the upstream GitHub vectors" {
    const allocator = std.testing.allocator;
    const digest = crypto.Digest.standard;
    const blob = try hashBlob(digest, "hello\n");
    try std.testing.expectEqualStrings("ce013625030ba8dba906f756967f9e9ca394464a", &blob.text());
    const tree = try hashTree(allocator, digest, &.{.{ .name = "a.txt", .mode = .@"100644", .oid = blob }});
    try std.testing.expectEqualStrings("2e81171448eb9f2ee3821e3d447aa6b2fe3ddba1", &tree.text());
    try std.testing.expectEqual(empty_tree, try hashTree(allocator, digest, &.{}));
    const unicode_tree = try hashTree(allocator, digest, &.{
        .{ .name = "\u{1d11e}", .mode = .@"100644", .oid = blob },
        .{ .name = "\u{e000}", .mode = .@"100644", .oid = blob },
        .{ .name = "é.txt", .mode = .@"100644", .oid = blob },
        .{ .name = "a", .mode = .@"040000", .oid = tree },
    });
    try std.testing.expectEqualStrings("ee897e4aa815ab4fa44b46906a53b7fad4c2b241", &unicode_tree.text());
    const person: Person = .{ .name = "VibeLang history", .email = "history@vibelang.invalid", .seconds = 1794009600 };
    var commit: CommitObject = .{ .tree = tree, .parents = &.{}, .author = person, .committer = person, .message = "m1 first\n\nMythical: m1\n" };
    const first = try hashCommit(allocator, digest, commit);
    try std.testing.expectEqualStrings("c01568472a7d08c389e3c4ddc379055981074253", &first.text());
    commit.parents = &.{first};
    commit.message = "no newline";
    try std.testing.expectEqualStrings("b36f2e7d31670bd6c089857eb67d018ededd62c2", &(try hashCommit(allocator, digest, commit)).text());
}

test "memory repository enforces type checks and atomic ref updates" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var memory = try Memory.init(allocator, .standard, &.{
        .{ .id = "abcd0001", .tree = empty_tree }, .{ .id = "abcd0002", .tree = empty_tree },
    });
    defer memory.deinit();
    const repo = memory.service();
    try std.testing.expectError(error.Invalid, repo.readCommit(repo.context, io, "abcd"));
    try std.testing.expectEqualStrings("abcd0001", (try repo.readCommit(repo.context, io, "abcd0001")).oid);
    try std.testing.expectEqual(@as(usize, 0), (try repo.readTree(repo.context, io, empty_tree)).len);

    const blob = try repo.writeBlob(repo.context, io, "hello\n");
    try std.testing.expectEqual(blob, try repo.writeBlob(repo.context, io, "hello\n"));
    try std.testing.expectEqualStrings("hello\n", try repo.readBlob(repo.context, io, blob));
    try std.testing.expectError(error.NotFound, repo.readTree(repo.context, io, blob));
    try std.testing.expectError(error.Invalid, repo.writeTree(repo.context, io, &.{.{ .name = "dir", .mode = .@"040000", .oid = blob }}));
    const inner = try repo.writeTree(repo.context, io, &.{.{ .name = "a.txt", .mode = .@"100644", .oid = blob }});
    const tree = try repo.writeTree(repo.context, io, &.{
        .{ .name = "a", .mode = .@"040000", .oid = inner },
        .{ .name = "a.txt", .mode = .@"100644", .oid = blob },
    });
    const entries = try repo.readTree(repo.context, io, tree);
    try std.testing.expectEqualStrings("a.txt", entries[0].name);
    try std.testing.expectEqualStrings("a", entries[1].name);
    const person: Person = .{ .name = "N", .email = "n@example.invalid", .seconds = 1 };
    const commit = try repo.writeCommit(repo.context, io, .{ .tree = tree, .parents = &.{}, .author = person, .committer = person, .message = "init" });
    const hex = commit.text();
    try std.testing.expectEqualStrings("init", (try repo.readCommit(repo.context, io, hex[0..10])).message);
    var conflicts: RefConflicts = .{};
    const head = "refs/heads/main";
    const notes = "refs/notes/log";
    try repo.updateRefs(repo.context, io, .{ .operation = "publish/once", .updates = &.{
        .{ .ref = head, .before = null, .after = commit },
        .{ .ref = notes, .before = null, .after = commit },
    } }, &conflicts);
    try std.testing.expectError(error.Conflict, repo.updateRefs(repo.context, io, .{ .operation = "publish/next", .updates = &.{
        .{ .ref = head, .before = commit, .after = blob },
        .{ .ref = notes, .before = null, .after = blob },
    } }, &conflicts));
    try std.testing.expectEqualDeep(&[_][]const u8{notes}, conflicts.slice());
    const refs = try repo.readRefs(repo.context, io, &.{ head, notes });
    try std.testing.expectEqual(@as(?ObjectId, commit), refs.slice()[0].oid);
    try std.testing.expectEqual(@as(?ObjectId, commit), refs.slice()[1].oid);
    try repo.updateRefs(repo.context, io, .{ .operation = "delete", .updates = &.{
        .{ .ref = notes, .before = commit, .after = null },
    } }, &conflicts);
    const changed = try repo.readRefs(repo.context, io, &.{ head, notes });
    try std.testing.expectEqual(@as(?ObjectId, null), changed.slice()[1].oid);
}
