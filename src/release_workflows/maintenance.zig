//! Verify recorded backup and restoration evidence without running host work.
const std = @import("std");
const common = @import("common.zig");
const repository = @import("repository.zig");
const Allocator = std.mem.Allocator;
const Text = []const u8;
const max_entries = 65_536;

pub const Error = std.mem.Allocator.Error || std.Io.Cancelable || error{
    InvalidBackupManifest,
    BackupUnavailable,
    BackupMismatch,
    RestoreMismatch,
};

pub const Entry = struct {
    path: Text,
    mode: u16,
    content: union(enum) { regular: struct { size: u64, sha256: repository.Digest }, symlink: Text, directory },
};

pub const Summary = enum { stack, branch_heads, machine_disks, run_journals };
pub const Backup = struct {
    version: Text,
    postgres_major: u32,
    schema_version: u32,
    quiesce_op: Text,
    quiesce_time_ms: i64,
    summaries: std.EnumSet(Summary),
    files: []const Entry,
};

pub const Observation = struct { directory_mode: u16, manifest_is_file: bool, files: []const Entry };
pub const Inventory = struct {
    context: ?*anyopaque,
    /// Collect metadata and digests from an anchored read-only backup snapshot.
    /// A symlink is recorded as a link and is never followed by this reader.
    read: *const fn (?*anyopaque, Allocator, std.Io) Error!Observation,
};

pub const VerifiedBackup = struct { entries: usize, postgres_major: u32, schema_version: u32 };

pub fn verifyBackup(allocator: Allocator, io: std.Io, backup: Backup, inventory: Inventory) Error!VerifiedBackup {
    try io.checkCancel();
    if (!common.text(backup.version, 256) or backup.postgres_major != 18 or backup.schema_version == 0 or
        !common.text(backup.quiesce_op, 256) or backup.quiesce_time_ms < -8_640_000_000_000_000 or backup.quiesce_time_ms > 8_640_000_000_000_000 or
        backup.summaries.count() != @typeInfo(Summary).@"enum".field_names.len or backup.files.len > max_entries) return error.InvalidBackupManifest;
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    var expected: std.StringHashMapUnmanaged(Entry) = .empty;
    for (backup.files) |file| {
        if (!repository.safeRelative(file.path) or excluded(file.path) or !validEntry(file) or
            file.content == .directory or common.equal(file.path, "MANIFEST.json")) return error.InvalidBackupManifest;
        const slot = try expected.getOrPut(arena, file.path);
        if (slot.found_existing) return error.InvalidBackupManifest;
        slot.value_ptr.* = file;
    }
    const dump = expected.get("postgres.dump") orelse return error.InvalidBackupManifest;
    if (dump.content != .regular) return error.InvalidBackupManifest;
    const observed = try inventory.read(inventory.context, arena, io);
    if (observed.directory_mode != 0o700 or !observed.manifest_is_file or observed.files.len > max_entries) return error.BackupMismatch;
    for (observed.files) |file| {
        try io.checkCancel();
        if (file.content == .directory or common.equal(file.path, "MANIFEST.json")) continue;
        const recorded = expected.fetchRemove(file.path) orelse return error.BackupMismatch;
        if (!sameEntry(recorded.value, file)) return error.BackupMismatch;
        if (common.equal(file.path, "state/config/secrets.json") and (file.mode != 0o600 or file.content != .regular)) return error.BackupMismatch;
    }
    if (expected.count() != 0) return error.BackupMismatch;
    return .{ .entries = backup.files.len, .postgres_major = backup.postgres_major, .schema_version = backup.schema_version };
}

pub const Table = struct { name: Text, excluded: []const Text = &.{}, count: u64, sha256: repository.Digest };
pub const Snapshot = struct { at: i64, tables: []const Table, files: []const Entry };
pub const Compare = struct { before_at: i64, after_at: i64, tables: usize, files: usize };

/// Preserve the pinned capture order and compare independent metadata, not
/// timestamps or the host provider's success message.
pub fn compareSnapshots(before: Snapshot, after: Snapshot) Error!Compare {
    if (before.tables.len == 0 or before.tables.len > max_entries or before.files.len > max_entries or
        before.tables.len != after.tables.len or before.files.len != after.files.len) return error.RestoreMismatch;
    for (before.tables, after.tables) |left, right| {
        if (!common.equal(left.name, right.name) or left.count != right.count or left.excluded.len != right.excluded.len or
            !std.mem.eql(u8, &left.sha256, &right.sha256)) return error.RestoreMismatch;
        for (left.excluded, right.excluded) |one, two| if (!common.equal(one, two)) return error.RestoreMismatch;
    }
    for (before.files, after.files) |left, right| if (!sameEntry(left, right)) return error.RestoreMismatch;
    return .{ .before_at = before.at, .after_at = after.at, .tables = after.tables.len, .files = after.files.len };
}

fn excluded(path: Text) bool {
    for ([_]Text{ "state/backups", "state/logs", "state/postgres" }) |prefix| {
        if (common.equal(path, prefix) or (path.len > prefix.len and std.mem.startsWith(u8, path, prefix) and path[prefix.len] == '/')) return true;
    }
    return false;
}

fn validEntry(entry: Entry) bool {
    if (entry.mode > 0o777) return false;
    return switch (entry.content) {
        .symlink => |target| common.text(target, 4096),
        else => true,
    };
}

fn sameEntry(left: Entry, right: Entry) bool {
    if (!common.equal(left.path, right.path) or left.mode != right.mode) return false;
    return switch (left.content) {
        .regular => |file| right.content == .regular and file.size == right.content.regular.size and
            std.mem.eql(u8, &file.sha256, &right.content.regular.sha256),
        .symlink => |target| right.content == .symlink and common.equal(target, right.content.symlink),
        .directory => right.content == .directory,
    };
}
