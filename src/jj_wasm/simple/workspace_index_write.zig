// SPDX-License-Identifier: Apache-2.0
//! Pure POSIX SimpleWorkspaceStore edits, from Jujutsu 1d7ce38.
const std = @import("std");
const proto = @import("proto.zig");
const working = @import("working_copy.zig");
const Allocator = std.mem.Allocator;

pub const Error = proto.Error || error{
    InvalidWorkspaceName,
    WorkspaceAlreadyExists,
    WorkspaceNotFound,
    BadPathEncoding,
    MetadataLimit,
};

/// Produce canonical name order independently of the input's order. Names
/// in preexisting rows follow the protobuf string schema. New operation
/// targets follow the stricter Smithers workspace name rules.
/// The caller owns the returned bytes.
pub fn encode(allocator: Allocator, current: working.WorkspaceIndex) Error![]u8 {
    if (current.workspaces.len > working.max_entries) return error.MetadataLimit;
    const rows = try allocator.dupe(working.Workspace, current.workspaces);
    defer allocator.free(rows);
    return sortAndEncode(allocator, rows);
}

/// Add an absent name and compute its POSIX path relative to the supplied
/// repository directory. An already-relative target is stored as supplied.
/// This function changes only the returned bytes.
pub fn add(
    allocator: Allocator,
    current: working.WorkspaceIndex,
    name: working.WorkspaceName,
    repo_path: []const u8,
    workspace_path: []const u8,
) Error![]u8 {
    try validateName(name);
    if (!std.fs.path.isAbsolutePosix(repo_path)) return error.BadPathEncoding;
    if (current.workspaces.len > working.max_entries) return error.MetadataLimit;
    if (current.find(name) != null) return error.WorkspaceAlreadyExists;
    if (current.workspaces.len == working.max_entries) return error.MetadataLimit;
    const path = try relativePath(allocator, repo_path, workspace_path);
    defer allocator.free(path);
    const rows = try allocator.alloc(working.Workspace, current.workspaces.len + 1);
    defer allocator.free(rows);
    @memcpy(rows[0..current.workspaces.len], current.workspaces);
    rows[current.workspaces.len] = .{ .name = name, .path = path };
    return sortAndEncode(allocator, rows);
}

/// Remove a registered name. A caller implementing an idempotent public
/// forget maps WorkspaceNotFound to a successful no-op.
pub fn forget(allocator: Allocator, current: working.WorkspaceIndex, name: working.WorkspaceName) Error![]u8 {
    try validateName(name);
    if (current.workspaces.len > working.max_entries) return error.MetadataLimit;
    var matched: ?usize = null;
    for (current.workspaces, 0..) |workspace, offset| {
        if (!std.mem.eql(u8, workspace.name.value, name.value)) continue;
        if (matched != null) return error.WorkspaceAlreadyExists;
        matched = offset;
    }
    const at = matched orelse return error.WorkspaceNotFound;
    const rows = try allocator.alloc(working.Workspace, current.workspaces.len - 1);
    defer allocator.free(rows);
    @memcpy(rows[0..at], current.workspaces[0..at]);
    @memcpy(rows[at..], current.workspaces[at + 1 ..]);
    return sortAndEncode(allocator, rows);
}

fn sortAndEncode(allocator: Allocator, rows: []working.Workspace) Error![]u8 {
    std.mem.sort(working.Workspace, rows, {}, lessThan);
    var index: proto.Encoder = .init(allocator);
    defer index.deinit();
    var row: proto.Encoder = .init(allocator);
    defer row.deinit();
    var previous: ?[]const u8 = null;
    for (rows) |workspace| {
        const name = workspace.name.value;
        if (!std.unicode.utf8ValidateSlice(name)) return error.InvalidWorkspaceName;
        if (previous) |last| {
            if (std.mem.eql(u8, last, name)) return error.WorkspaceAlreadyExists;
        }
        previous = name;
        try validatePath(workspace.path);
        row.buffer.clearRetainingCapacity();
        // Prost omits default scalar fields, including empty path bytes.
        if (name.len != 0) try row.bytes(1, name);
        if (workspace.path.len != 0) try row.bytes(2, workspace.path);
        try index.bytes(1, row.buffer.items);
    }
    return index.finish();
}

fn lessThan(_: void, left: working.Workspace, right: working.Workspace) bool {
    return std.mem.order(u8, left.name.value, right.name.value) == .lt;
}

pub fn validateName(name: working.WorkspaceName) Error!void {
    if (name.value.len == 0 or name.value[0] == '.') return error.InvalidWorkspaceName;
    for (name.value) |byte| {
        if (!std.ascii.isAlphanumeric(byte) and byte != '.' and byte != '_' and byte != '-') return error.InvalidWorkspaceName;
    }
}

fn validatePath(path: []const u8) Error!void {
    if (path.len > proto.max_message_bytes) return error.MetadataLimit;
    if (std.mem.findScalar(u8, path, 0) != null) return error.BadPathEncoding;
}

/// Port of jj_core::file_util::relative_path and Unix slash_path. Inputs are
/// normally normalized by the caller. Component comparison skips redundant
/// separators and interior dots, without resolving parent components or
/// symlinks. Raw suffix bytes and unmatched targets are preserved.
pub fn relativePath(allocator: Allocator, from: []const u8, to: []const u8) Error![]u8 {
    try validatePath(from);
    try validatePath(to);
    var left: Components = .{ .path = from };
    var right: Components = .{ .path = to };
    const Pair = struct { from: Components, to: Components };
    var common: ?Pair = null;
    while (left.next()) |source| {
        const target = right.next() orelse break;
        if (!std.mem.eql(u8, from[source.start..source.end], to[target.start..target.end])) break;
        common = .{ .from = left, .to = right };
    }
    var suffixes = common orelse return allocator.dupe(u8, to);
    var depth: usize = 0;
    while (suffixes.from.next() != null) depth += 1;
    const suffix = suffixes.to.suffix();
    if (depth == 0) return allocator.dupe(u8, if (suffix.len == 0) "." else suffix);
    const parent_len = 3 * depth - 1;
    const separator: usize = @intFromBool(suffix.len != 0);
    const len = parent_len + separator + suffix.len;
    if (len > proto.max_message_bytes) return error.MetadataLimit;
    const path = try allocator.alloc(u8, len);
    for (0..depth) |offset| {
        const start = 3 * offset;
        path[start..][0..2].* = "..".*;
        if (start + 2 < len) path[start + 2] = '/';
    }
    @memcpy(path[parent_len + separator ..], suffix);
    return path;
}

const Components = struct {
    path: []const u8,
    cursor: usize = 0,

    const Component = struct { start: usize, end: usize };

    fn next(components: *Components) ?Component {
        if (components.cursor == 0 and std.fs.path.isAbsolutePosix(components.path)) {
            components.cursor = 1;
            return .{ .start = 0, .end = 1 };
        }
        while (components.cursor < components.path.len) {
            while (components.cursor < components.path.len and components.path[components.cursor] == '/') components.cursor += 1;
            const start = components.cursor;
            if (start == components.path.len) return null;
            while (components.cursor < components.path.len and components.path[components.cursor] != '/') components.cursor += 1;
            if (start != 0 and std.mem.eql(u8, components.path[start..components.cursor], ".")) continue;
            return .{ .start = start, .end = components.cursor };
        }
        return null;
    }

    fn suffix(components: *Components) []const u8 {
        const first = components.next() orelse return "";
        var end = first.end;
        while (components.next()) |component| end = component.end;
        return components.path[first.start..end];
    }
};

test {
    _ = @import("workspace_index_write_conformance.zig");
}
