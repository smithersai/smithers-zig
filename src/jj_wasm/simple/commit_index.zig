// SPDX-License-Identifier: Apache-2.0
//! Read-only DefaultIndexStore version 6 from Jujutsu 1d7ce38. Segments use
//! SimpleBackend ID widths. Callers supply immutable bytes and parent views.
const std = @import("std");
const object = @import("object.zig");
const operations = @import("op_store/model.zig");
const proto = @import("proto.zig");
const Allocator = std.mem.Allocator;

pub const CommitId = object.Id;
pub const ChangeId = object.ChangeId;
pub const SegmentId = object.Id;
pub const Position = u32;

pub const ReadonlyIndexLoadError = error{
    UnexpectedVersion,
    InvalidIndex,
    IndexLimit,
    IndexIdentityMismatch,
    IndexParentMismatch,
};
pub const AssociationError = proto.Error || error{ LoadAssociation, IndexLimit };
pub const PrefixError = error{InvalidPrefix};
pub const ViewError = Allocator.Error || error{ CommitIndexMismatch, RequiresCommitHeadReconciliation };

pub const version: u32 = 6;
pub const max_segment_bytes = 64 * 1024 * 1024;
pub const max_chain_depth = 32;
pub const max_changed_path_segments = 1024;
const overflow_flag: u32 = 0x8000_0000;
const missing_position = std.math.maxInt(u32);
const graph_entry_size = 16 + @sizeOf(CommitId);

pub const Association = struct {
    commit_segment_id: SegmentId,
    changed_path_start_commit_pos: ?Position,
    changed_path_segment_ids: []const SegmentId,

    pub fn deinit(association: *Association, allocator: Allocator) void {
        allocator.free(association.changed_path_segment_ids);
        association.* = undefined;
    }
};

/// Decodes the operation-to-index link (`index/op_links/<operation ID>`).
pub fn decodeAssociation(allocator: Allocator, bytes: []const u8) AssociationError!Association {
    var commit_id: ?SegmentId = null;
    var start: ?Position = null;
    var changed: std.ArrayList(SegmentId) = .empty;
    errdefer changed.deinit(allocator);
    var decoder: proto.Decoder = .{ .bytes = bytes };
    while (try decoder.next()) |field| switch (field.tag) {
        1 => commit_id = try readAssociationId(field.value),
        2 => {
            if (field.value != .varint or field.value.varint > std.math.maxInt(Position)) return error.LoadAssociation;
            start = @intCast(field.value.varint);
        },
        3 => {
            if (changed.items.len >= max_changed_path_segments) return error.IndexLimit;
            try changed.append(allocator, try readAssociationId(field.value));
        },
        else => {},
    };
    const id = commit_id orelse return error.LoadAssociation;
    if (start == null and changed.items.len != 0) return error.LoadAssociation;
    return .{
        .commit_segment_id = id,
        .changed_path_start_commit_pos = start,
        .changed_path_segment_ids = try changed.toOwnedSlice(allocator),
    };
}

fn readAssociationId(value: proto.Field.Value) AssociationError!SegmentId {
    if (value != .bytes or value.bytes.len != @sizeOf(SegmentId)) return error.LoadAssociation;
    return value.bytes[0..@sizeOf(SegmentId)].*;
}

pub const Entry = struct {
    position: Position,
    generation: u32,
    commit_id: CommitId,
    change_id: ChangeId,
    parents: Positions,
};

/// Graph order is preserved. An overflow list borrows the segment bytes.
pub const Positions = struct {
    storage: union(enum) {
        none,
        one: Position,
        two: [2]Position,
        overflow: []const u8,
    } = .none,
    base: Position = 0,

    pub fn count(positions: Positions) u32 {
        return switch (positions.storage) {
            .none => 0,
            .one => 1,
            .two => 2,
            .overflow => |bytes| @intCast(bytes.len / 4),
        };
    }

    pub fn at(positions: Positions, index: u32) ?Position {
        if (index >= positions.count()) return null;
        const offset = switch (positions.storage) {
            .none => return null,
            .one => |value| value,
            .two => |values| values[index],
            .overflow => |bytes| readInt(bytes, @as(usize, index) * 4),
        };
        return positions.base + offset;
    }
};

fn PrefixResolution(comptime Match: type) type {
    return union(enum) {
        no_match,
        single_match: Match,
        ambiguous_match,
    };
}

pub const CommitResolution = PrefixResolution(Entry);
pub const ChangeResolution = PrefixResolution(ChangeMatch);

pub const ChangeMatch = struct {
    change_id: ChangeId,
    segment: *const Segment,

    /// Visits commits with this change in descending global position order.
    /// Entries are drawn from the persisted graph, including hidden commits.
    pub fn positions(result: ChangeMatch) ChangePositions {
        return .{ .change_id = result.change_id, .segment = result.segment };
    }
};

pub const ChangePositions = struct {
    change_id: ChangeId,
    segment: ?*const Segment,
    current: Positions = .{},
    remaining: u32 = 0,

    pub fn next(positions: *ChangePositions) ?Position {
        while (positions.remaining == 0) {
            const segment = positions.segment orelse return null;
            positions.segment = segment.parent;
            const lookup = segment.findExact(.change, &positions.change_id) orelse continue;
            positions.current = segment.changePositions(lookup);
            positions.remaining = positions.current.count();
        }
        positions.remaining -= 1;
        return positions.current.at(positions.remaining);
    }
};

const Table = enum { commit, change };
const Tables = struct {
    graph: []const u8,
    commit_lookup: []const u8,
    change_ids: []const u8,
    change_lookup: []const u8,
    parent_overflow: []const u8,
    change_overflow: []const u8,
};

/// The byte buffer and all parent segments must outlive this view and results
/// borrowed from it. After decoding, keep the supplied bytes immutable.
pub const Segment = struct {
    id: SegmentId,
    parent: ?*const Segment,
    num_parent_commits: Position,
    num_local_commits: u32,
    depth: u8,
    tables: Tables,

    pub fn numCommits(segment: *const Segment) u32 {
        return segment.num_parent_commits + segment.num_local_commits;
    }

    pub fn entryByPosition(segment: *const Segment, position: Position) ?Entry {
        const owner = segment.ownerOf(position) orelse return null;
        return owner.localEntry(position - owner.num_parent_commits);
    }

    pub fn entryById(segment: *const Segment, id: CommitId) ?Entry {
        var current: ?*const Segment = segment;
        while (current) |level| : (current = level.parent) {
            const lookup = level.findExact(.commit, &id) orelse continue;
            return level.localEntry(level.commitPosition(lookup));
        }
        return null;
    }

    /// Confirm the stored heads form an antichain and every working-copy
    /// commit is visible through that frontier.
    pub fn validateView(segment: *const Segment, allocator: Allocator, view: operations.View) ViewError!void {
        if (view.head_ids.len == 0) return error.RequiresCommitHeadReconciliation;
        var heads = try std.DynamicBitSetUnmanaged.initEmpty(allocator, segment.numCommits());
        defer heads.deinit(allocator);
        var visible = try std.DynamicBitSetUnmanaged.initEmpty(allocator, segment.numCommits());
        defer visible.deinit(allocator);
        for (view.head_ids) |raw| {
            const id = object.exact(CommitId, raw) catch return error.CommitIndexMismatch;
            if (std.mem.eql(u8, &id, &object.root_commit)) return error.RequiresCommitHeadReconciliation;
            const entry = segment.entryById(id) orelse return error.CommitIndexMismatch;
            if (heads.isSet(entry.position)) return error.RequiresCommitHeadReconciliation;
            heads.set(entry.position);
            visible.set(entry.position);
        }
        var position = segment.numCommits();
        while (position != 0) {
            position -= 1;
            if (!visible.isSet(position)) continue;
            const entry = segment.entryByPosition(position) orelse return error.CommitIndexMismatch;
            for (0..entry.parents.count()) |offset| {
                const parent = entry.parents.at(@intCast(offset)) orelse return error.CommitIndexMismatch;
                if (parent >= position) return error.CommitIndexMismatch;
                if (heads.isSet(parent)) return error.RequiresCommitHeadReconciliation;
                visible.set(parent);
            }
        }
        for (view.wc_commit_ids) |workspace| {
            const id = object.exact(CommitId, workspace.value) catch return error.CommitIndexMismatch;
            const entry = segment.entryById(id) orelse return error.CommitIndexMismatch;
            if (!visible.isSet(entry.position)) return error.RequiresCommitHeadReconciliation;
        }
    }

    pub fn resolveCommitPrefix(segment: *const Segment, text: []const u8) PrefixError!CommitResolution {
        const prefix = try Prefix.parse(text, @sizeOf(CommitId), .hex);
        var match: ?Entry = null;
        var current: ?*const Segment = segment;
        while (current) |level| : (current = level.parent) {
            const lookup = level.lowerBound(.commit, prefix.minimum());
            if (!level.prefixMatches(.commit, lookup, &prefix)) continue;
            if (match != null or level.prefixMatches(.commit, lookup + 1, &prefix)) return .ambiguous_match;
            match = level.localEntry(level.commitPosition(lookup));
        }
        return if (match) |entry| .{ .single_match = entry } else .no_match;
    }

    pub const ChangePrefixEncoding = enum { hex, reverse_hex };

    pub fn resolveChangePrefix(segment: *const Segment, text: []const u8, encoding: ChangePrefixEncoding) PrefixError!ChangeResolution {
        const prefix = try Prefix.parse(text, @sizeOf(ChangeId), encoding);
        var match: ?ChangeId = null;
        var current: ?*const Segment = segment;
        while (current) |level| : (current = level.parent) {
            const lookup = level.lowerBound(.change, prefix.minimum());
            if (!level.prefixMatches(.change, lookup, &prefix)) continue;
            if (level.prefixMatches(.change, lookup + 1, &prefix)) return .ambiguous_match;
            const id = level.changeId(lookup);
            if (match) |prev| {
                if (!std.mem.eql(u8, &prev, &id)) return .ambiguous_match;
            }
            match = id;
        }
        return if (match) |id| .{ .single_match = .{ .change_id = id, .segment = segment } } else .no_match;
    }

    fn ownerOf(segment: *const Segment, position: Position) ?*const Segment {
        if (position >= segment.numCommits()) return null;
        var current: ?*const Segment = segment;
        while (current) |level| : (current = level.parent) {
            if (position >= level.num_parent_commits) return level;
        }
        return null;
    }

    fn localEntry(segment: *const Segment, local: Position) ?Entry {
        const row = segment.graphEntry(local);
        const parents = segment.parentPositions(row) orelse return null;
        return .{
            .position = segment.num_parent_commits + local,
            .generation = readInt(row, 0),
            .commit_id = row[16..][0..@sizeOf(CommitId)].*,
            .change_id = segment.changeId(readInt(row, 12)),
            .parents = parents,
        };
    }

    fn parentPositions(segment: *const Segment, row: []const u8) ?Positions {
        const first = readInt(row, 4);
        const second = readInt(row, 8);
        if (first < overflow_flag) {
            if (second < overflow_flag) return .{ .storage = .{ .two = .{ first, second } } };
            if (second != missing_position) return null;
            return .{ .storage = .{ .one = first } };
        }
        if (first == missing_position and second == missing_position) return .{};
        if (second < overflow_flag or ~second < 3) return null;
        const table = segment.tables.parent_overflow;
        const start: usize = ~first;
        const count: usize = ~second;
        const slots = table.len / 4;
        if (start > slots or count > slots - start) return null;
        return .{ .storage = .{ .overflow = table[start * 4 ..][0 .. count * 4] } };
    }

    fn changePositions(segment: *const Segment, lookup: u32) Positions {
        const pos = readInt(segment.tables.change_lookup, @as(usize, lookup) * 4);
        if (pos < overflow_flag) return .{ .storage = .{ .one = pos }, .base = segment.num_parent_commits };
        const start = @as(usize, ~pos) * 4;
        const end = segment.changeGroupEnd(lookup, start);
        return .{
            .storage = .{ .overflow = segment.tables.change_overflow[start..end] },
            .base = segment.num_parent_commits,
        };
    }

    fn changeGroupEnd(segment: *const Segment, lookup: u32, start: usize) usize {
        var index = start;
        while (index < segment.tables.change_overflow.len) : (index += 4) {
            const local = readInt(segment.tables.change_overflow, index);
            if (local >= segment.num_local_commits or readInt(segment.graphEntry(local), 12) != lookup) break;
        }
        return index;
    }

    fn prefixMatches(segment: *const Segment, table: Table, lookup: u32, prefix: *const Prefix) bool {
        return lookup < segment.lookupCount(table) and prefix.matches(segment.lookupId(table, lookup));
    }

    fn findExact(segment: *const Segment, table: Table, id: []const u8) ?u32 {
        const lookup = segment.lowerBound(table, id);
        if (lookup == segment.lookupCount(table)) return null;
        return if (std.mem.eql(u8, segment.lookupId(table, lookup), id)) lookup else null;
    }

    fn lowerBound(segment: *const Segment, table: Table, minimum: []const u8) u32 {
        var low: u32 = 0;
        var high = segment.lookupCount(table);
        while (low < high) {
            const mid = low + (high - low) / 2;
            switch (std.mem.order(u8, segment.lookupId(table, mid), minimum)) {
                .lt => low = mid + 1,
                .eq, .gt => high = mid,
            }
        }
        return low;
    }

    fn lookupCount(segment: *const Segment, table: Table) u32 {
        return switch (table) {
            .commit => segment.num_local_commits,
            .change => @intCast(segment.tables.change_ids.len / @sizeOf(ChangeId)),
        };
    }

    fn lookupId(segment: *const Segment, table: Table, lookup: u32) []const u8 {
        return switch (table) {
            .commit => segment.graphEntry(segment.commitPosition(lookup))[16..],
            .change => segment.tables.change_ids[@as(usize, lookup) * @sizeOf(ChangeId) ..][0..@sizeOf(ChangeId)],
        };
    }

    fn commitPosition(segment: *const Segment, lookup: u32) Position {
        return readInt(segment.tables.commit_lookup, @as(usize, lookup) * 4);
    }

    fn graphEntry(segment: *const Segment, local: Position) []const u8 {
        return segment.tables.graph[@as(usize, local) * graph_entry_size ..][0..graph_entry_size];
    }

    fn changeId(segment: *const Segment, lookup: u32) ChangeId {
        return segment.lookupId(.change, lookup)[0..@sizeOf(ChangeId)].*;
    }
};

pub fn readParentId(bytes: []const u8) ReadonlyIndexLoadError!?SegmentId {
    return (try readHeader(bytes)).parent;
}

pub fn decode(bytes: []const u8, parent: ?*const Segment, expected: ?SegmentId) ReadonlyIndexLoadError!Segment {
    const header = try readHeader(bytes);
    const start = if (parent) |view| view.numCommits() else 0;
    if (header.parent) |id| {
        const view = parent orelse return error.IndexParentMismatch;
        if (!std.mem.eql(u8, &view.id, &id)) return error.IndexParentMismatch;
        if (view.depth >= max_chain_depth) return error.IndexLimit;
    } else if (parent != null) return error.IndexParentMismatch;

    const tables = try readTables(bytes[header.tables_start..]);
    const count: u32 = @intCast(tables.graph.len / graph_entry_size);
    if (start >= overflow_flag or count >= overflow_flag - start) return error.IndexLimit;
    const id = object.blobId(bytes);
    if (expected) |requested| {
        if (!std.mem.eql(u8, &requested, &id)) return error.IndexIdentityMismatch;
    }
    const segment: Segment = .{
        .id = id,
        .parent = parent,
        .num_parent_commits = start,
        .num_local_commits = count,
        .depth = if (parent) |view| view.depth + 1 else 1,
        .tables = tables,
    };
    try validateGraph(&segment);
    try validateCommitLookup(&segment);
    try validateChangeLookup(&segment);
    return segment;
}

const Header = struct { parent: ?SegmentId, tables_start: usize };

fn readHeader(bytes: []const u8) ReadonlyIndexLoadError!Header {
    if (bytes.len > max_segment_bytes) return error.IndexLimit;
    if (bytes.len < 8) return error.InvalidIndex;
    if (readInt(bytes, 0) != version) return error.UnexpectedVersion;
    const parent_len = readInt(bytes, 4);
    if (parent_len == 0) return .{ .parent = null, .tables_start = 8 };
    if (parent_len != 2 * @sizeOf(SegmentId) or parent_len > bytes.len - 8) return error.InvalidIndex;
    const end = 8 + parent_len;
    var id: SegmentId = undefined;
    _ = std.fmt.hexToBytes(&id, bytes[8..end]) catch return error.InvalidIndex;
    return .{ .parent = id, .tables_start = end };
}

fn readTables(bytes: []const u8) ReadonlyIndexLoadError!Tables {
    if (bytes.len < 16) return error.InvalidIndex;
    const commits = readInt(bytes, 0);
    const changes = readInt(bytes, 4);
    const parents_overflow = readInt(bytes, 8);
    const changes_overflow = readInt(bytes, 12);
    if (changes > commits) return error.InvalidIndex;
    var body = bytes[16..];
    const graph = try takeTable(&body, commits, graph_entry_size);
    const commit_lookup = try takeTable(&body, commits, 4);
    const change_ids = try takeTable(&body, changes, @sizeOf(ChangeId));
    const change_lookup = try takeTable(&body, changes, 4);
    const parent_overflow = try takeTable(&body, parents_overflow, 4);
    const change_overflow = try takeTable(&body, changes_overflow, 4);
    if (body.len != 0) return error.InvalidIndex;
    return .{
        .graph = graph,
        .commit_lookup = commit_lookup,
        .change_ids = change_ids,
        .change_lookup = change_lookup,
        .parent_overflow = parent_overflow,
        .change_overflow = change_overflow,
    };
}

fn takeTable(rest: *[]const u8, count: u32, stride: usize) ReadonlyIndexLoadError![]const u8 {
    if (count > rest.len / stride) return error.InvalidIndex;
    const len = @as(usize, count) * stride;
    const table = rest.*[0..len];
    rest.* = rest.*[len..];
    return table;
}

fn validateGraph(segment: *const Segment) ReadonlyIndexLoadError!void {
    var used: usize = 0;
    for (0..segment.num_local_commits) |local| {
        const row = segment.graphEntry(@intCast(local));
        if (readInt(row, 12) >= segment.lookupCount(.change)) return error.InvalidIndex;
        const parents = segment.parentPositions(row) orelse return error.InvalidIndex;
        if (parents.storage == .overflow) {
            const overflow_pos: usize = ~readInt(row, 4);
            if (overflow_pos != used) return error.InvalidIndex;
            used += parents.count();
        }
        const position = segment.num_parent_commits + @as(Position, @intCast(local));
        var generation: u32 = 0;
        for (0..parents.count()) |index| {
            const parent = parents.at(@intCast(index)) orelse return error.InvalidIndex;
            if (parent >= position) return error.InvalidIndex;
            const owner = segment.ownerOf(parent) orelse return error.InvalidIndex;
            const parent_generation = readInt(owner.graphEntry(parent - owner.num_parent_commits), 0);
            const next = std.math.add(u32, parent_generation, 1) catch return error.InvalidIndex;
            generation = @max(generation, next);
        }
        if (readInt(row, 0) != generation) return error.InvalidIndex;
    }
    if (used != segment.tables.parent_overflow.len / 4) return error.InvalidIndex;
}

fn validateCommitLookup(segment: *const Segment) ReadonlyIndexLoadError!void {
    var prev: ?[]const u8 = null;
    for (0..segment.num_local_commits) |index| {
        const local = segment.commitPosition(@intCast(index));
        if (local >= segment.num_local_commits) return error.InvalidIndex;
        const id = segment.graphEntry(local)[16..];
        if (prev) |before| {
            if (std.mem.order(u8, before, id) != .lt) return error.InvalidIndex;
        }
        var ancestor = segment.parent;
        while (ancestor) |view| : (ancestor = view.parent) {
            if (view.findExact(.commit, id) != null) return error.InvalidIndex;
        }
        prev = id;
    }
}

fn validateChangeLookup(segment: *const Segment) ReadonlyIndexLoadError!void {
    var prev: ?[]const u8 = null;
    var used: usize = 0;
    var matched: u32 = 0;
    for (0..segment.lookupCount(.change)) |index| {
        const lookup: u32 = @intCast(index);
        const id = segment.lookupId(.change, lookup);
        if (prev) |before| {
            if (std.mem.order(u8, before, id) != .lt) return error.InvalidIndex;
        }
        prev = id;
        const position = readInt(segment.tables.change_lookup, index * 4);
        if (position < overflow_flag) {
            if (position >= segment.num_local_commits or readInt(segment.graphEntry(position), 12) != lookup) return error.InvalidIndex;
            matched += 1;
            continue;
        }
        if (~position != used / 4) return error.InvalidIndex;
        const end = segment.changeGroupEnd(lookup, used);
        if (end - used < 8) return error.InvalidIndex;
        var pos = readInt(segment.tables.change_overflow, used);
        var offset = used + 4;
        while (offset < end) : (offset += 4) {
            const next = readInt(segment.tables.change_overflow, offset);
            if (next <= pos) return error.InvalidIndex;
            pos = next;
        }
        matched += @intCast((end - used) / 4);
        used = end;
    }
    if (used != segment.tables.change_overflow.len or matched != segment.num_local_commits) return error.InvalidIndex;
}

fn readInt(bytes: []const u8, offset: usize) u32 {
    return std.mem.readInt(u32, bytes[offset..][0..4], .little);
}

const Prefix = struct {
    bytes: [@sizeOf(CommitId)]u8 = undefined,
    len: usize,
    odd: bool,

    fn parse(text: []const u8, width: usize, encoding: Segment.ChangePrefixEncoding) PrefixError!Prefix {
        if (text.len > width * 2) return error.InvalidPrefix;
        var prefix: Prefix = .{ .len = (text.len + 1) / 2, .odd = text.len % 2 != 0 };
        for (text, 0..) |character, index| {
            const lower = std.ascii.toLower(character);
            const digit = switch (encoding) {
                .hex => std.fmt.charToDigit(lower, 16) catch return error.InvalidPrefix,
                .reverse_hex => if (lower >= 'k' and lower <= 'z') 'z' - lower else return error.InvalidPrefix,
            };
            if (index % 2 == 0) {
                prefix.bytes[index / 2] = digit << 4;
            } else {
                prefix.bytes[index / 2] |= digit;
            }
        }
        return prefix;
    }

    fn minimum(prefix: *const Prefix) []const u8 {
        return prefix.bytes[0..prefix.len];
    }

    fn matches(prefix: *const Prefix, id: []const u8) bool {
        if (!prefix.odd) return std.mem.startsWith(u8, id, prefix.minimum());
        const last = prefix.len - 1;
        return std.mem.startsWith(u8, id, prefix.bytes[0..last]) and id[last] & 0xf0 == prefix.bytes[last];
    }
};

test {
    _ = @import("commit_index/conformance.zig");
}
