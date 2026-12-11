// SPDX-License-Identifier: Apache-2.0
//! Canonical writer for jj 1d7ce38 SimpleOpStore's protobuf conversion.
const std = @import("std");
const model = @import("model.zig");
const proto = @import("../proto.zig");
const wire = @import("wire.zig");
const Allocator = std.mem.Allocator;
const Encoder = proto.Encoder;
const Error = wire.Error;

pub fn operation(allocator: Allocator, value: model.Operation) Error![]u8 {
    if (value.synthetic_root or value.parents.len == 0) return error.InvalidOpStoreOperation;
    try checkLen(value.parents.len);
    var output: Encoder = .init(allocator);
    defer output.deinit();
    try output.bytes(1, &value.view_id);
    for (value.parents) |parent| try output.bytes(2, &parent);
    try writeMetadata(&output, value.metadata);
    if (value.commit_predecessors) |predecessors| {
        try checkEntries(predecessors);
        for (predecessors) |entry| try writePredecessors(&output, entry);
        try output.varint(5, 1);
    }
    return finish(&output);
}

pub fn view(allocator: Allocator, value: model.View) Error![]u8 {
    try checkLen(value.head_ids.len);
    var previous: ?[]const u8 = null;
    for (value.head_ids) |head| try checkOrder(&previous, head);
    try checkEntries(value.local_bookmarks);
    try checkEntries(value.local_tags);
    try checkEntries(value.remote_views);
    try checkEntries(value.git_refs);
    try checkEntries(value.git_heads);
    try checkEntries(value.wc_commit_ids);
    var output: Encoder = .init(allocator);
    defer output.deinit();
    for (value.head_ids) |head| try output.bytes(1, head);
    for (value.git_refs) |item| try writeNamedTarget(&output, 3, item, 3);
    try writeBookmarks(&output, value.local_bookmarks, value.remote_views);
    for (value.local_tags) |item| try writeNamedTarget(&output, 6, item, 2);
    for (value.wc_commit_ids) |item| try writePair(&output, 8, item, false);
    for (value.git_heads) |item| {
        if (std.mem.eql(u8, item.name, model.default_workspace)) {
            try writeTarget(&output, 9, item.value);
            break;
        }
    }
    for (value.remote_views) |item| try writeRemoteView(&output, item);
    try output.varint(12, 1);
    for (value.git_heads) |item| try writeNamedTarget(&output, 13, item, 2);
    return finish(&output);
}

fn finish(output: *Encoder) Error![]u8 {
    var input: wire.Decoder = .{ .bytes = output.buffer.items };
    var fields: usize = 0;
    while (try input.next()) |_| : (fields += 1) {
        if (fields == wire.max_entries) return error.OpStoreTooManyEntries;
    }
    return output.finish();
}

fn writeMetadata(output: *Encoder, value: model.Metadata) Error!void {
    try checkEntries(value.attributes);
    var metadata: Encoder = .init(output.allocator);
    defer metadata.deinit();
    try writeTimestamp(&metadata, 1, value.start_time);
    try writeTimestamp(&metadata, 2, value.end_time);
    try writeText(&metadata, 3, value.description, false);
    try writeText(&metadata, 4, value.hostname, false);
    try writeText(&metadata, 5, value.username, false);
    for (value.attributes) |entry| try writePair(&metadata, 6, entry, true);
    if (value.is_snapshot) try metadata.varint(7, 1);
    if (value.workspace_name) |name| try writeText(&metadata, 8, name, true);
    try output.bytes(3, metadata.buffer.items);
}

fn writeTimestamp(output: *Encoder, tag: u29, value: model.Timestamp) Error!void {
    var timestamp: Encoder = .init(output.allocator);
    defer timestamp.deinit();
    if (value.millis_since_epoch != 0) try timestamp.varint(1, @bitCast(value.millis_since_epoch));
    if (value.tz_offset != 0) try timestamp.varint(2, @bitCast(@as(i64, value.tz_offset)));
    try output.bytes(tag, timestamp.buffer.items);
}

fn writePredecessors(output: *Encoder, entry: model.Entry([]const []const u8)) Error!void {
    try checkLen(entry.value.len);
    var nested: Encoder = .init(output.allocator);
    defer nested.deinit();
    if (entry.name.len != 0) try nested.bytes(1, entry.name);
    for (entry.value) |id| try nested.bytes(2, id);
    try output.bytes(4, nested.buffer.items);
}

fn writePair(output: *Encoder, tag: u29, entry: model.Entry([]const u8), value_is_text: bool) Error!void {
    var nested: Encoder = .init(output.allocator);
    defer nested.deinit();
    try writeText(&nested, 1, entry.name, false);
    if (value_is_text) {
        try writeText(&nested, 2, entry.value, false);
    } else if (entry.value.len != 0) {
        try nested.bytes(2, entry.value);
    }
    try output.bytes(tag, nested.buffer.items);
}

const LegacyRemoteBookmark = struct {
    bookmark: []const u8,
    remote: []const u8,
    value: model.RemoteRef,

    fn lessThan(_: void, left: LegacyRemoteBookmark, right: LegacyRemoteBookmark) bool {
        return switch (std.mem.order(u8, left.bookmark, right.bookmark)) {
            .lt => true,
            .gt => false,
            .eq => std.mem.lessThan(u8, left.remote, right.remote),
        };
    }
};

fn writeBookmarks(output: *Encoder, local: []const model.Entry(model.RefTarget), remotes: []const model.Entry(model.RemoteView)) Error!void {
    var bookmarks: std.ArrayList(LegacyRemoteBookmark) = .empty;
    defer bookmarks.deinit(output.allocator);
    for (remotes) |remote| {
        try checkEntries(remote.value.bookmarks);
        for (remote.value.bookmarks) |item|
            try wire.append(LegacyRemoteBookmark, output.allocator, &bookmarks, .{
                .bookmark = item.name,
                .remote = remote.name,
                .value = item.value,
            });
    }
    std.mem.sortUnstable(LegacyRemoteBookmark, bookmarks.items, {}, LegacyRemoteBookmark.lessThan);
    var local_index: usize = 0;
    var remote_index: usize = 0;
    while (local_index < local.len or remote_index < bookmarks.items.len) {
        const use_local = local_index < local.len and (remote_index == bookmarks.items.len or
            std.mem.order(u8, local[local_index].name, bookmarks.items[remote_index].bookmark) != .gt);
        const name = if (use_local) local[local_index].name else bookmarks.items[remote_index].bookmark;
        const target = if (use_local) local[local_index].value else model.RefTarget{};
        if (use_local) {
            // A decoded view omits absent local bookmarks.
            if (target.isAbsent()) return error.InvalidRefTarget;
            local_index += 1;
        }
        var nested: Encoder = .init(output.allocator);
        defer nested.deinit();
        try writeText(&nested, 1, name, false);
        try writeTarget(&nested, 2, target);
        while (remote_index < bookmarks.items.len and std.mem.eql(u8, name, bookmarks.items[remote_index].bookmark)) : (remote_index += 1) {
            const remote = bookmarks.items[remote_index];
            var tracking: Encoder = .init(output.allocator);
            defer tracking.deinit();
            try writeText(&tracking, 1, remote.remote, false);
            try writeTarget(&tracking, 2, remote.value.target);
            // Legacy remote state is optional; the pinned writer always sets it.
            try tracking.varint(3, @backingInt(remote.value.state));
            try nested.bytes(3, tracking.buffer.items);
        }
        try output.bytes(5, nested.buffer.items);
    }
}

fn writeRemoteView(output: *Encoder, entry: model.Entry(model.RemoteView)) Error!void {
    try checkEntries(entry.value.tags);
    var remote: Encoder = .init(output.allocator);
    defer remote.deinit();
    try writeText(&remote, 1, entry.name, false);
    for (entry.value.bookmarks) |item| try writeRemoteRef(&remote, 2, item);
    for (entry.value.tags) |item| try writeRemoteRef(&remote, 3, item);
    try output.bytes(11, remote.buffer.items);
}

fn writeRemoteRef(output: *Encoder, tag: u29, entry: model.Entry(model.RemoteRef)) Error!void {
    try checkTarget(entry.value.target);
    var nested: Encoder = .init(output.allocator);
    defer nested.deinit();
    try writeText(&nested, 1, entry.name, false);
    for (entry.value.target.terms) |term| try writeTerm(&nested, 2, term);
    if (entry.value.state != .new) try nested.varint(3, @backingInt(entry.value.state));
    try output.bytes(tag, nested.buffer.items);
}

fn writeNamedTarget(output: *Encoder, tag: u29, entry: model.Entry(model.RefTarget), target_tag: u29) Error!void {
    var nested: Encoder = .init(output.allocator);
    defer nested.deinit();
    try writeText(&nested, 1, entry.name, false);
    try writeTarget(&nested, target_tag, entry.value);
    try output.bytes(tag, nested.buffer.items);
}

fn writeTarget(output: *Encoder, tag: u29, target: model.RefTarget) Error!void {
    try checkTarget(target);
    var conflict: Encoder = .init(output.allocator);
    defer conflict.deinit();
    var index: usize = 1;
    while (index < target.terms.len) : (index += 2) try writeTerm(&conflict, 1, target.terms[index]);
    index = 0;
    while (index < target.terms.len) : (index += 2) try writeTerm(&conflict, 2, target.terms[index]);
    var nested: Encoder = .init(output.allocator);
    defer nested.deinit();
    try nested.bytes(3, conflict.buffer.items);
    try output.bytes(tag, nested.buffer.items);
}

fn writeTerm(output: *Encoder, tag: u29, term: ?[]const u8) Error!void {
    var nested: Encoder = .init(output.allocator);
    defer nested.deinit();
    if (term) |id| try nested.bytes(1, id);
    try output.bytes(tag, nested.buffer.items);
}

fn writeText(output: *Encoder, tag: u29, value: []const u8, present: bool) Error!void {
    if (!std.unicode.utf8ValidateSlice(value)) return error.InvalidUtf8;
    if (present or value.len != 0) try output.bytes(tag, value);
}

fn checkEntries(entries: anytype) Error!void {
    try checkLen(entries.len);
    var previous: ?[]const u8 = null;
    for (entries) |entry| try checkOrder(&previous, entry.name);
}

fn checkOrder(previous: *?[]const u8, key: []const u8) error{InvalidOpStoreOrder}!void {
    if (previous.*) |prior| {
        if (!std.mem.lessThan(u8, prior, key)) return error.InvalidOpStoreOrder;
    }
    previous.* = key;
}

fn checkLen(len: usize) error{OpStoreTooManyEntries}!void {
    if (len > wire.max_entries) return error.OpStoreTooManyEntries;
}

fn checkTarget(target: model.RefTarget) Error!void {
    try checkLen(target.terms.len);
    if (target.terms.len % 2 == 0) return error.InvalidRefTarget;
}
