// SPDX-License-Identifier: Apache-2.0
//! Full DefaultIndexStore v6 serialization from Jujutsu 1d7ce38. Graph rows
//! retain their global positions in the parentless result.
const std = @import("std");
const index = @import("commit_index.zig");
const incremental = @import("index_append.zig");
const object = @import("object.zig");
const Allocator = std.mem.Allocator;
const Position = index.Position;

pub const Error = incremental.Error;
pub const Owned = incremental.OwnedAppend;

const word_size = @sizeOf(u32);
const header_size = 6 * word_size;
const generation_offset = 0;
const first_parent_offset = word_size;
const second_parent_offset = 2 * word_size;
const change_offset = 3 * word_size;
const commit_offset = 4 * word_size;
const row_size = commit_offset + @sizeOf(index.CommitId);
const no_parent = std.math.maxInt(u32);

pub fn root(allocator: Allocator) Error!Owned {
    return write(allocator, .{});
}

/// Writes the virtual root followed by the workspace's first working commit.
pub fn initial(allocator: Allocator, commit_id: index.CommitId, change_id: index.ChangeId) Error!Owned {
    if (std.mem.eql(u8, &commit_id, &object.root_commit)) return error.InvalidIndex;
    return write(allocator, .{ .tail = .{
        .commit_id = commit_id,
        .change_id = change_id,
        .generation = 1,
        .parents = .{ .positions = &.{0} },
    } });
}

/// Appends to a verified immutable index while flattening all of its segments.
/// An exact retry reuses the current segment ID and association without bytes.
pub fn compactAppend(
    allocator: Allocator,
    current: *const index.Segment,
    commit_id: index.CommitId,
    change_id: index.ChangeId,
    parent_positions: []const Position,
) Error!Owned {
    if (parent_positions.len > incremental.max_parent_positions) return error.IndexLimit;
    if (parent_positions.len == 0 or std.mem.eql(u8, &commit_id, &object.root_commit)) return error.InvalidIndex;
    if (current.entryById(commit_id) != null) return incremental.build(allocator, current, commit_id, change_id, parent_positions);
    var generation: u32 = 0;
    for (parent_positions) |position| {
        const entry = current.entryByPosition(position) orelse return error.InvalidIndex;
        const next = std.math.add(u32, entry.generation, 1) catch return error.InvalidIndex;
        generation = @max(generation, next);
    }
    return write(allocator, .{
        .current = current,
        .tail = .{
            .commit_id = commit_id,
            .change_id = change_id,
            .generation = generation,
            .parents = .{ .positions = parent_positions },
        },
    });
}

const Parents = union(enum) {
    indexed: index.Positions,
    positions: []const Position,

    fn count(parents: Parents) u32 {
        return switch (parents) {
            .indexed => |value| value.count(),
            .positions => |value| @intCast(value.len),
        };
    }

    fn at(parents: Parents, offset: u32) Error!Position {
        return switch (parents) {
            .indexed => |value| value.at(offset) orelse error.InvalidIndex,
            .positions => |value| value[offset],
        };
    }
};

const Row = struct {
    commit_id: index.CommitId,
    change_id: index.ChangeId,
    generation: u32,
    parents: Parents,
};

const Source = struct {
    current: ?*const index.Segment = null,
    tail: ?Row = null,

    fn baseCount(source: Source) u32 {
        return if (source.current) |view| view.numCommits() else 1;
    }

    fn rowAt(source: Source, position: Position) Error!Row {
        if (position == source.baseCount()) return source.tail orelse error.InvalidIndex;
        if (source.current) |current| {
            const entry = current.entryByPosition(position) orelse return error.InvalidIndex;
            return .{
                .commit_id = entry.commit_id,
                .change_id = entry.change_id,
                .generation = entry.generation,
                .parents = .{ .indexed = entry.parents },
            };
        }
        return .{ .commit_id = object.root_commit, .change_id = @splat(0), .generation = 0, .parents = .{ .positions = &.{} } };
    }
};

const ChangeRow = struct { change_id: index.ChangeId, position: Position };

fn write(allocator: Allocator, source: Source) Error!Owned {
    const count = @as(u64, source.baseCount()) + @intFromBool(source.tail != null);
    const fixed_size = header_size + count * (row_size + word_size);
    if (fixed_size > index.max_segment_bytes) return error.IndexLimit;
    const rows: u32 = @intCast(count);

    const change_order = try allocator.alloc(ChangeRow, rows);
    defer allocator.free(change_order);
    const commit_order = try allocator.alloc(Position, rows);
    defer allocator.free(commit_order);
    var parent_overflow: u64 = 0;
    for (change_order, commit_order, 0..) |*change, *commit, position| {
        const local: Position = @intCast(position);
        const row = try source.rowAt(local);
        const parents = row.parents.count();
        if (parents > 2) parent_overflow += parents;
        change.* = .{ .change_id = row.change_id, .position = local };
        commit.* = local;
    }
    std.mem.sortUnstable(ChangeRow, change_order, {}, changeLess);

    var groups: u64 = 0;
    var change_overflow: u64 = 0;
    var start: usize = 0;
    while (start < rows) {
        const end = groupEnd(change_order, start);
        groups += 1;
        if (end - start > 1) change_overflow += end - start;
        start = end;
    }

    const size = fixed_size + groups * (@sizeOf(index.ChangeId) + word_size) +
        (parent_overflow + change_overflow) * word_size;
    if (size > index.max_segment_bytes) return error.IndexLimit;
    const bytes = try allocator.alloc(u8, @intCast(size));
    errdefer allocator.free(bytes);

    const header = bytes[0..header_size];
    for ([_]u32{ index.version, 0, rows, @intCast(groups), @intCast(parent_overflow), @intCast(change_overflow) }, 0..) |word, i| {
        putWord(header, i * word_size, word);
    }
    var content = bytes[header_size..];
    const graph = take(&content, @as(usize, rows) * row_size);
    const commits = take(&content, @as(usize, rows) * word_size);
    const change_ids = take(&content, @as(usize, @intCast(groups)) * @sizeOf(index.ChangeId));
    const change_lookup = take(&content, @as(usize, @intCast(groups)) * word_size);
    const parents = take(&content, @as(usize, @intCast(parent_overflow)) * word_size);
    try writeGraph(source, rows, graph, parents);
    std.mem.sortUnstable(Position, commit_order, graph, commitLess);
    for (commit_order, 0..) |position, i| putWord(commits, i * word_size, position);
    writeChanges(change_order, graph, change_ids, change_lookup, content);

    const id = object.blobId(bytes);
    return .{
        .allocator = allocator,
        .segment_id = id,
        .segment_bytes = bytes,
        // SegmentControl field 1 is the sole field for a commit-only index.
        .association_bytes = [2]u8{ 0x0a, @sizeOf(index.SegmentId) } ++ id,
        .position = rows - 1,
    };
}

fn writeGraph(source: Source, rows: u32, graph: []u8, overflow: []u8) Error!void {
    var overflow_next: u32 = 0;
    for (0..rows) |position| {
        const row = try source.rowAt(@intCast(position));
        const dest = graph[position * row_size ..][0..row_size];
        const parents = row.parents.count();
        const positions: [2]Position = switch (parents) {
            0 => .{ no_parent, no_parent },
            1 => .{ try row.parents.at(0), no_parent },
            2 => .{ try row.parents.at(0), try row.parents.at(1) },
            else => positions: {
                const start = overflow_next;
                for (0..parents) |parent| {
                    const index_pos = try row.parents.at(@intCast(parent));
                    putWord(overflow, @as(usize, overflow_next) * word_size, index_pos);
                    overflow_next += 1;
                }
                break :positions .{ ~start, ~parents };
            },
        };
        putWord(dest, generation_offset, row.generation);
        putWord(dest, first_parent_offset, positions[0]);
        putWord(dest, second_parent_offset, positions[1]);
        @memcpy(dest[commit_offset..], &row.commit_id);
        // The sorted change pass fills the change lookup slot.
    }
}

fn writeChanges(order: []const ChangeRow, graph: []u8, ids: []u8, lookup: []u8, overflow: []u8) void {
    var start: usize = 0;
    var group: u32 = 0;
    var overflow_next: u32 = 0;
    while (start < order.len) : (group += 1) {
        const end = groupEnd(order, start);
        const members = order[start..end];
        @memcpy(ids[@as(usize, group) * @sizeOf(index.ChangeId) ..][0..@sizeOf(index.ChangeId)], &members[0].change_id);
        const pointer = if (members.len == 1) members[0].position else ~overflow_next;
        putWord(lookup, @as(usize, group) * word_size, pointer);
        for (members) |entry| {
            putWord(graph, @as(usize, entry.position) * row_size + change_offset, group);
            if (members.len > 1) {
                putWord(overflow, @as(usize, overflow_next) * word_size, entry.position);
                overflow_next += 1;
            }
        }
        start = end;
    }
}

fn groupEnd(changes: []const ChangeRow, start: usize) usize {
    const id = &changes[start].change_id;
    var end = start + 1;
    while (end < changes.len and std.mem.eql(u8, id, &changes[end].change_id)) end += 1;
    return end;
}

fn changeLess(_: void, lhs: ChangeRow, rhs: ChangeRow) bool {
    return switch (std.mem.order(u8, &lhs.change_id, &rhs.change_id)) {
        .lt => true,
        .gt => false,
        .eq => lhs.position < rhs.position,
    };
}

fn commitLess(graph: []const u8, lhs: Position, rhs: Position) bool {
    const left = @as(usize, lhs) * row_size + commit_offset;
    const right = @as(usize, rhs) * row_size + commit_offset;
    return std.mem.order(u8, graph[left..][0..@sizeOf(index.CommitId)], graph[right..][0..@sizeOf(index.CommitId)]) == .lt;
}

fn take(cursor: *[]u8, size: usize) []u8 {
    const table = cursor.*[0..size];
    cursor.* = cursor.*[size..];
    return table;
}

fn putWord(bytes: []u8, pos: usize, value: u32) void {
    std.mem.writeInt(u32, bytes[pos..][0..word_size], value, .little);
}

test {
    _ = @import("index_compact/conformance.zig");
}
