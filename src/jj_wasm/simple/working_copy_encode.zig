// SPDX-License-Identifier: Apache-2.0
//! Canonical LocalWorkingCopy protobuf output at Jujutsu 1d7ce38.
const std = @import("std");
const proto = @import("proto.zig");
const repo_path = @import("repo_path.zig");
const working_copy = @import("working_copy.zig");
const Allocator = std.mem.Allocator;
const Encoder = proto.Encoder;

pub const Error = proto.Error || error{
    EncodeCheckout,
    EncodeTreeState,
    InvalidRepoPath,
    MetadataLimit,
};

/// The caller owns the returned checkout protobuf. A decoded legacy checkout
/// already carries the default workspace name explicitly.
pub fn encodeCheckout(allocator: Allocator, checkout: working_copy.Checkout) Error![]u8 {
    const name = checkout.workspace_name.value;
    if (name.len == 0 or !std.unicode.utf8ValidateSlice(name)) return error.EncodeCheckout;
    var output: Encoder = .init(allocator);
    defer output.deinit();
    try output.bytes(2, &checkout.operation_id);
    try output.bytes(3, name);
    return output.finish();
}

/// The caller owns the returned tree-state protobuf. Paths must be internal
/// RepoPaths, and file entries must be sorted and unique in RepoPath order.
pub fn encodeTreeState(allocator: Allocator, state: working_copy.TreeState) Error![]u8 {
    try validate(state);
    var output: Encoder = .init(allocator);
    defer output.deinit();
    for (state.file_states) |entry| try writeFileEntry(&output, entry);
    try writeSparsePatterns(&output, state.sparse_patterns);
    if (state.watchman_clock) |clock| try writeClock(&output, clock);
    for (state.root.tree_ids) |id| try output.bytes(5, &id);
    try output.varint(6, 1);
    for (state.root.conflict_labels) |label| try output.bytes(7, label);
    return output.finish();
}

fn validate(state: working_copy.TreeState) Error!void {
    const tree_ids = state.root.tree_ids;
    const labels = state.root.conflict_labels;
    if (tree_ids.len > working_copy.max_merge_terms or labels.len > working_copy.max_merge_terms or
        state.file_states.len > working_copy.max_entries or state.sparse_patterns.len > working_copy.max_entries)
        return error.MetadataLimit;
    if (tree_ids.len % 2 == 0) return error.EncodeTreeState;
    if (labels.len > 0) {
        if (tree_ids.len == 1 or labels.len != tree_ids.len) return error.EncodeTreeState;
        var labeled = false;
        for (labels) |label| {
            if (!std.unicode.utf8ValidateSlice(label)) return error.EncodeTreeState;
            labeled = labeled or label.len != 0;
        }
        if (!labeled) return error.EncodeTreeState;
    }
    var previous: ?[]const u8 = null;
    for (state.file_states) |entry| {
        const path = entry.path.value;
        if (path.len == 0) return error.InvalidRepoPath;
        try validatePath(path);
        if (previous) |prior| {
            if (repo_path.order(prior, path) != .lt) return error.EncodeTreeState;
        }
        previous = path;
    }
    for (state.sparse_patterns) |path| try validatePath(path.value);
    if (state.watchman_clock) |clock| {
        if (clock == .string and !std.unicode.utf8ValidateSlice(clock.string)) return error.EncodeTreeState;
    }
}

fn validatePath(path: []const u8) Error!void {
    if (path.len == 0) return;
    var components = std.mem.splitScalar(u8, path, '/');
    while (components.next()) |component| {
        if (!repo_path.isCanonicalComponent(component) or
            std.mem.eql(u8, component, ".") or std.mem.eql(u8, component, ".."))
            return error.InvalidRepoPath;
    }
}

fn writeFileEntry(output: *Encoder, entry: working_copy.FileEntry) Error!void {
    var row: Encoder = .init(output.allocator);
    defer row.deinit();
    try row.bytes(1, entry.path.value);
    try writeFileState(&row, entry.state);
    try output.bytes(2, row.buffer.items);
}

fn writeFileState(output: *Encoder, value: working_copy.FileState) Error!void {
    var state: Encoder = .init(output.allocator);
    defer state.deinit();
    if (value.mtime_millis_since_epoch != 0) try state.varint(1, @bitCast(value.mtime_millis_since_epoch));
    if (value.size != 0) try state.varint(2, value.size);
    const kind: u64 = switch (value.file_type) {
        .normal => |normal| if (normal.executable) 2 else 0,
        .symlink => 1,
        .git_submodule => 4,
    };
    if (kind != 0) try state.varint(3, kind);
    if (value.materialized_conflict_data) |conflict| {
        var nested: Encoder = .init(output.allocator);
        defer nested.deinit();
        if (conflict.conflict_marker_len != 0) try nested.varint(1, conflict.conflict_marker_len);
        try state.bytes(5, nested.buffer.items);
    }
    try output.bytes(2, state.buffer.items);
}

fn writeSparsePatterns(output: *Encoder, paths: []const working_copy.RepoPath) Error!void {
    var sparse: Encoder = .init(output.allocator);
    defer sparse.deinit();
    for (paths) |path| try sparse.bytes(1, path.value);
    try output.bytes(3, sparse.buffer.items);
}

fn writeClock(output: *Encoder, value: working_copy.WatchmanClock) Error!void {
    var clock: Encoder = .init(output.allocator);
    defer clock.deinit();
    switch (value) {
        .empty => {},
        .string => |text| try clock.bytes(1, text),
        .unix_timestamp => |time| try clock.varint(2, @bitCast(time)),
    }
    try output.bytes(4, clock.buffer.items);
}

test {
    _ = @import("working_copy_encode_conformance.zig");
}
