// SPDX-License-Identifier: Apache-2.0
//! Single-row incremental DefaultIndexStore v6 serialization from Jujutsu
//! 1d7ce38, lib/src/default_index/{mutable,readonly,store}.rs.
const std = @import("std");
const index = @import("commit_index.zig");
const object = @import("object.zig");
const Allocator = std.mem.Allocator;

pub const Error = Allocator.Error || error{ InvalidIndex, IndexLimit };

const overflow_flag: u32 = 0x8000_0000;
const missing_position = std.math.maxInt(u32);
const parent_name_len = @sizeOf(index.SegmentId) * 2;
const word_size = @sizeOf(u32);
const fixed_segment_len = 12 * word_size + parent_name_len + @sizeOf(index.CommitId) + @sizeOf(index.ChangeId);
pub const max_parent_positions = (index.max_segment_bytes - fixed_segment_len) / word_size;

pub const OwnedAppend = struct {
    allocator: Allocator,
    segment_id: index.SegmentId,
    /// Null when the current index already contains the identical graph entry.
    segment_bytes: ?[]const u8,
    /// Commit-only SegmentControl protobuf, stored inline. A caller borrows
    /// these bytes as long as this result remains alive.
    association_bytes: [2 + @sizeOf(index.SegmentId)]u8,
    position: index.Position,

    pub fn deinit(append: *OwnedAppend) void {
        if (append.segment_bytes) |bytes| append.allocator.free(bytes);
        append.* = undefined;
    }
};

/// Build a new one-row segment over a verified, immutable current index.
/// Parent positions are global and retained in commit order. The caller owns
/// the result and can release it after publication. No input bytes are retained.
pub fn build(
    allocator: Allocator,
    current: *const index.Segment,
    commit_id: index.CommitId,
    change_id: index.ChangeId,
    parent_positions: []const index.Position,
) Error!OwnedAppend {
    if (parent_positions.len > max_parent_positions) return error.IndexLimit;
    if (parent_positions.len == 0 or std.mem.eql(u8, &commit_id, &object.root_commit)) return error.InvalidIndex;
    // The pinned mutable writer reuses its parent when the requested commit
    // is already indexed. Check graph metadata before treating it as a retry.
    if (current.entryById(commit_id)) |entry| {
        if (!std.mem.eql(u8, &entry.change_id, &change_id) or entry.parents.count() != parent_positions.len) return error.InvalidIndex;
        for (parent_positions, 0..) |position, offset| {
            if (entry.parents.at(@intCast(offset)) != position) return error.InvalidIndex;
        }
        return .{
            .allocator = allocator,
            .segment_id = current.id,
            .segment_bytes = null,
            .association_bytes = association(current.id),
            .position = entry.position,
        };
    }
    const position = current.numCommits();
    if (current.depth >= index.max_chain_depth or position >= overflow_flag - 1) return error.IndexLimit;
    var generation: u32 = 0;
    for (parent_positions) |parent_position| {
        const entry = current.entryByPosition(parent_position) orelse return error.InvalidIndex;
        const next = std.math.add(u32, entry.generation, 1) catch return error.InvalidIndex;
        generation = @max(generation, next);
    }

    const overflow: []const index.Position = if (parent_positions.len > 2) parent_positions else &.{};
    const overflow_count: u32 = @intCast(overflow.len);
    const inline_parents: [2]u32 = switch (parent_positions.len) {
        1 => .{ parent_positions[0], missing_position },
        2 => .{ parent_positions[0], parent_positions[1] },
        else => .{ ~@as(u32, 0), ~overflow_count },
    };
    const bytes = try allocator.alloc(u8, fixed_segment_len + overflow.len * word_size);
    var cursor = bytes;
    putInt(&cursor, index.version);
    putInt(&cursor, parent_name_len);
    const parent_hex = object.hex(current.id);
    putBytes(&cursor, &parent_hex);
    // Table counts, then the single graph entry.
    for ([_]u32{ 1, 1, overflow_count, 0, generation, inline_parents[0], inline_parents[1], 0 }) |word| {
        putInt(&cursor, word);
    }
    putBytes(&cursor, &commit_id);
    putInt(&cursor, 0); // Commit lookup points to local position zero.
    putBytes(&cursor, &change_id);
    putInt(&cursor, 0); // Change lookup points to the same local position.
    for (overflow) |word| putInt(&cursor, word);

    const id = object.blobId(bytes);
    return .{
        .allocator = allocator,
        .segment_id = id,
        .segment_bytes = bytes,
        .association_bytes = association(id),
        .position = position,
    };
}

fn association(id: index.SegmentId) [2 + @sizeOf(index.SegmentId)]u8 {
    // default_index.proto SegmentControl field 1 is a length-delimited ID.
    return [2]u8{ (1 << 3) | 2, @sizeOf(index.SegmentId) } ++ id;
}

fn putInt(cursor: *[]u8, value: u32) void {
    std.mem.writeInt(u32, cursor.*[0..word_size], value, .little);
    cursor.* = cursor.*[word_size..];
}

fn putBytes(cursor: *[]u8, bytes: []const u8) void {
    @memcpy(cursor.*[0..bytes.len], bytes);
    cursor.* = cursor.*[bytes.len..];
}

test {
    _ = @import("index_append_conformance.zig");
}
