// SPDX-License-Identifier: Apache-2.0
//! Projection of jj-core op_store.rs after protobuf normalization.
const std = @import("std");
const Hash = @import("hash.zig").Hash;

pub const ObjectIdLength = 64;
pub const OperationId = [ObjectIdLength]u8;
pub const ViewId = [ObjectIdLength]u8;
pub const default_workspace = "default";
pub const root_operation_id: OperationId = @splat(0);
pub const root_view_id: ViewId = @splat(0);
const root_parent: [1]OperationId = .{root_operation_id};

pub fn Entry(comptime V: type) type {
    return struct { name: []const u8, value: V };
}

pub const Timestamp = struct {
    millis_since_epoch: i64 = 0,
    tz_offset: i32 = 0,

    fn hash(time: Timestamp, state: *Hash) void {
        state.int(i64, time.millis_since_epoch);
        state.int(i32, time.tz_offset);
    }
};

pub const Metadata = struct {
    start_time: Timestamp = .{},
    end_time: Timestamp = .{},
    description: []const u8 = "",
    hostname: []const u8 = "",
    username: []const u8 = "",
    is_snapshot: bool = false,
    workspace_name: ?[]const u8 = null,
    attributes: []const Entry([]const u8) = &.{},

    fn hash(metadata: Metadata, state: *Hash) void {
        metadata.start_time.hash(state);
        metadata.end_time.hash(state);
        state.bytes(metadata.description);
        state.bytes(metadata.hostname);
        state.bytes(metadata.username);
        state.int(u8, @intFromBool(metadata.is_snapshot));
        state.some(metadata.workspace_name != null);
        if (metadata.workspace_name) |name| state.bytes(name);
        hashByteMap(state, metadata.attributes);
    }
};

pub const Operation = struct {
    view_id: ViewId,
    parents: []const OperationId = &.{},
    metadata: Metadata = .{},
    commit_predecessors: ?[]const Entry([]const []const u8) = null,
    synthetic_root: bool = false,

    pub fn root() Operation {
        return .{ .view_id = root_view_id, .commit_predecessors = &.{}, .synthetic_root = true };
    }

    /// Parentless legacy operations are presented as children of the virtual root.
    pub fn readParents(operation: Operation) []const OperationId {
        if (operation.parents.len == 0 and !operation.synthetic_root) return &root_parent;
        return operation.parents;
    }

    /// Hash the stored structural value before legacy parent projection.
    pub fn contentHash(operation: Operation) OperationId {
        var state: Hash = .{};
        state.bytes(&operation.view_id);
        state.count(operation.parents.len);
        for (operation.parents) |parent| state.bytes(&parent);
        operation.metadata.hash(&state);
        state.some(operation.commit_predecessors != null);
        if (operation.commit_predecessors) |predecessors| {
            state.count(predecessors.len);
            for (predecessors) |entry| {
                state.bytes(entry.name);
                state.count(entry.value.len);
                for (entry.value) |id| state.bytes(id);
            }
        }
        return state.finish();
    }
};

const absent_terms: [1]?[]const u8 = .{null};

pub const RefTarget = struct {
    /// Positive and negative terms alternate, beginning and ending with a positive term.
    terms: []const ?[]const u8 = &absent_terms,

    pub fn normalId(target: RefTarget) ?[]const u8 {
        return if (target.terms.len == 1) target.terms[0] else null;
    }

    pub fn isAbsent(target: RefTarget) bool {
        return target.terms.len == 1 and target.terms[0] == null;
    }

    fn hash(target: RefTarget, state: *Hash) void {
        state.count(target.terms.len);
        for (target.terms) |term| {
            state.some(term != null);
            if (term) |id| state.bytes(id);
        }
    }
};

pub const RemoteRefState = enum(u32) { new = 0, tracked = 1 };
pub const RemoteRef = struct {
    target: RefTarget,
    state: RemoteRefState = .new,
};

pub const RemoteView = struct {
    bookmarks: []const Entry(RemoteRef) = &.{},
    tags: []const Entry(RemoteRef) = &.{},
};

pub const View = struct {
    /// Decoded sets and maps are deduplicated and sorted by raw byte order.
    head_ids: []const []const u8 = &.{},
    local_bookmarks: []const Entry(RefTarget) = &.{},
    local_tags: []const Entry(RefTarget) = &.{},
    remote_views: []const Entry(RemoteView) = &.{},
    git_refs: []const Entry(RefTarget) = &.{},
    git_heads: []const Entry(RefTarget) = &.{},
    wc_commit_ids: []const Entry([]const u8) = &.{},

    pub fn workspaceCommit(view: View, workspace_name: []const u8) ?[]const u8 {
        for (view.wc_commit_ids) |entry| {
            if (std.mem.eql(u8, entry.name, workspace_name)) return entry.value;
        }
        return null;
    }

    pub fn contentHash(view: View) ViewId {
        var state: Hash = .{};
        state.count(view.head_ids.len);
        for (view.head_ids) |head| state.bytes(head);
        hashTargets(&state, view.local_bookmarks);
        hashTargets(&state, view.local_tags);
        state.count(view.remote_views.len);
        for (view.remote_views) |entry| {
            state.bytes(entry.name);
            hashRemoteRefs(&state, entry.value.bookmarks);
            hashRemoteRefs(&state, entry.value.tags);
        }
        hashTargets(&state, view.git_refs);
        hashTargets(&state, view.git_heads);
        hashByteMap(&state, view.wc_commit_ids);
        return state.finish();
    }
};

fn hashByteMap(state: *Hash, entries: []const Entry([]const u8)) void {
    state.count(entries.len);
    for (entries) |entry| {
        state.bytes(entry.name);
        state.bytes(entry.value);
    }
}

fn hashTargets(state: *Hash, entries: []const Entry(RefTarget)) void {
    state.count(entries.len);
    for (entries) |entry| {
        state.bytes(entry.name);
        entry.value.hash(state);
    }
}

fn hashRemoteRefs(state: *Hash, entries: []const Entry(RemoteRef)) void {
    state.count(entries.len);
    for (entries) |entry| {
        state.bytes(entry.name);
        entry.value.target.hash(state);
        state.int(u32, @backingInt(entry.value.state));
    }
}
