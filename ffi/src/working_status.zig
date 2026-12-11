// SPDX-License-Identifier: AGPL-3.0-or-later
//! Working-tree projection derived from pinned Smithers native lib.rs.
const std = @import("std");
const diff = @import("smithers_status_lines");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const max_paths = 100_000;
const max_path_bytes = 65_536;
const max_total_path_bytes = 8 * 1024 * 1024;
const max_blob_bytes = 64 * 1024 * 1024;

pub const FfiErrorCode = enum {
    file_not_found,
    workspace_source_missing,
    landing_receipt_missing,
    invalid_argument,
    bad_request,
    not_found,
    unprocessable_entity,
    conflict,
    internal,
};

pub const FfiError = struct {
    code: FfiErrorCode,
    message: []const u8,

    pub fn envelope(fault: FfiError) ErrorResponse {
        const message = if (fault.message.len <= 4096 and std.unicode.utf8ValidateSlice(fault.message))
            fault.message
        else
            "repository operation failed";
        return .{ .@"error" = message, .code = fault.code };
    }
};
pub const ErrorResponse = struct { @"error": []const u8, code: FfiErrorCode };
pub const Error = diff.Error || error{InvalidSnapshot};

pub const Side = union(enum) { file: []const u8, non_file };
pub const TreeChange = struct {
    path: []const u8,
    before: ?Side = null,
    after: ?Side = null,
};
pub const Bookmark = struct { name: []const u8, commits: []const []const u8 };

pub const Snapshot = struct {
    backend: enum { git, jj },
    change_id: []const u8,
    working_commit: []const u8,
    parents: []const []const u8,
    bookmarks: []const Bookmark = &.{},
    changes: []const TreeChange,
};

pub const Status = struct {
    backend: []const u8,
    branch: []const u8,
    head: []const u8,
    changes: []const File,
};

pub const File = struct {
    path: []const u8,
    status: enum { added, deleted, modified },
    staged: bool = true,
    add: u32,
    del: u32,
};

/// All borrowed text remains tied to the snapshot. The caller owns the returned
/// change array. The scratch allocator is used only for transient blob comparisons.
pub fn project(allocator: Allocator, scratch: Allocator, snapshot: Snapshot) Error!Status {
    if (snapshot.changes.len > max_paths or snapshot.bookmarks.len > max_paths or snapshot.parents.len > max_paths or
        !validChangeId(snapshot.change_id) or !validCommit(snapshot.working_commit)) return error.InvalidSnapshot;
    const head = snapshot.change_id[0..@min(8, snapshot.change_id.len)];
    var rows: std.ArrayList(File) = .empty;
    defer rows.deinit(allocator);
    try rows.ensureTotalCapacity(allocator, snapshot.changes.len);
    var remaining: usize = max_total_path_bytes;
    for (snapshot.changes) |change| {
        if (!validPath(change.path) or change.path.len > remaining) return error.InvalidSnapshot;
        remaining -= change.path.len;
        if (change.before == null and change.after == null) continue;
        const left = try normalized(scratch, change.before);
        defer scratch.free(left);
        const right = try normalized(scratch, change.after);
        defer scratch.free(right);
        const edits = try diff.edits(scratch, left, right);
        defer scratch.free(edits);
        var add: u32 = 0;
        var del: u32 = 0;
        for (edits) |edit| switch (edit.kind) {
            .keep => {},
            .remove => del += 1,
            .add => add += 1,
        };
        rows.appendAssumeCapacity(.{
            .path = change.path,
            .status = if (change.before == null) .added else if (change.after == null) .deleted else .modified,
            .add = add,
            .del = del,
        });
    }
    std.mem.sortUnstable(File, rows.items, {}, lessThan);
    if (rows.items.len > 1) for (rows.items[1..], rows.items[0 .. rows.items.len - 1]) |right, left| {
        if (std.mem.eql(u8, left.path, right.path)) return error.InvalidSnapshot;
    };
    return .{
        .backend = @tagName(snapshot.backend),
        .branch = try branch(scratch, snapshot, head),
        .head = head,
        .changes = try rows.toOwnedSlice(allocator),
    };
}

fn normalized(allocator: Allocator, side: ?Side) Error![]u8 {
    const value = side orelse return &.{};
    if (value != .file) return &.{};
    const bytes = value.file;
    if (bytes.len > max_blob_bytes) return error.InvalidSnapshot;
    if (bytes.len == 0 or !std.unicode.utf8ValidateSlice(bytes)) return &.{};
    var output: std.ArrayList(u8) = .empty;
    defer output.deinit(allocator);
    try output.ensureTotalCapacity(allocator, bytes.len + 1);
    var start: usize = 0;
    while (std.mem.indexOfScalarPos(u8, bytes, start, '\n')) |end| {
        const finish = if (end > start and bytes[end - 1] == '\r') end - 1 else end;
        output.appendSliceAssumeCapacity(bytes[start..finish]);
        output.appendAssumeCapacity('\n');
        start = end + 1;
    }
    if (start < bytes.len) {
        output.appendSliceAssumeCapacity(bytes[start..]);
        output.appendAssumeCapacity('\n');
    }
    return output.toOwnedSlice(allocator);
}

fn branch(allocator: Allocator, snapshot: Snapshot, head: []const u8) Error![]const u8 {
    var candidates: std.StringHashMapUnmanaged(void) = .empty;
    defer candidates.deinit(allocator);
    try candidates.put(allocator, snapshot.working_commit, {});
    for (snapshot.parents) |parent| {
        if (!validCommit(parent)) return error.InvalidSnapshot;
        try candidates.put(allocator, parent, {});
    }
    var best: ?[]const u8 = null;
    var remaining: usize = max_paths;
    for (snapshot.bookmarks) |bookmark| {
        if (bookmark.name.len == 0 or bookmark.name.len > max_path_bytes or bookmark.commits.len > remaining or
            !std.unicode.utf8ValidateSlice(bookmark.name)) return error.InvalidSnapshot;
        remaining -= bookmark.commits.len;
        for (bookmark.commits) |commit| {
            if (!validCommit(commit)) return error.InvalidSnapshot;
            if (!candidates.contains(commit)) continue;
            if (best == null or std.mem.order(u8, bookmark.name, best.?) == .lt) best = bookmark.name;
        }
    }
    return best orelse head;
}

fn validCommit(text: []const u8) bool {
    if (text.len == 0 or text.len > 128) return false;
    for (text) |byte| if (!std.ascii.isHex(byte)) return false;
    return true;
}

fn validChangeId(text: []const u8) bool {
    if (text.len == 0 or text.len > 128) return false;
    for (text) |byte| if (!std.ascii.isAlphanumeric(byte)) return false;
    return true;
}

fn validPath(path: []const u8) bool {
    if (path.len == 0 or path.len > max_path_bytes or !std.unicode.utf8ValidateSlice(path) or
        std.mem.findScalar(u8, path, 0) != null) return false;
    var components = std.mem.splitScalar(u8, path, '/');
    while (components.next()) |part| {
        if (part.len == 0 or std.mem.eql(u8, part, ".") or std.mem.eql(u8, part, "..")) return false;
    }
    return true;
}

fn lessThan(_: void, left: File, right: File) bool {
    return std.mem.order(u8, left.path, right.path) == .lt;
}

pub const Read = union(enum) { snapshot: Snapshot, err: FfiError };
pub const Reader = struct {
    context: ?*anyopaque,
    /// Snapshot a repository without publishing changes to its working-copy operation.
    read: *const fn (?*anyopaque, Allocator, Io, []const u8) (Allocator.Error || Io.Cancelable)!Read,
};
