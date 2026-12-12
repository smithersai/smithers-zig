//! Electric 1.5.28 / TanStack Electric 0.6.2 tag-index state for an eager shape.
const std = @import("std");
const batch = @import("batch.zig");
const http = @import("http.zig");
const json = @import("../rpc/json.zig");

const Allocator = std.mem.Allocator;
const Json = batch.Json;
const Text = []const u8;
pub const Error = Allocator.Error || error{ InvalidMembership, MembershipLimit };

pub const Limits = struct {
    state_bytes: usize = 16 * 1024 * 1024,
    row_tags: usize = 64,
    rows: usize = 100_000,
    tag_bytes: usize = 4096,
    work: usize = 1_000_000,

    pub fn valid(limits: Limits) bool {
        return limits.state_bytes >= 64 and limits.state_bytes <= 64 * 1024 * 1024 and
            limits.row_tags > 0 and limits.row_tags <= 256 and
            limits.rows > 0 and limits.rows <= 1_000_000 and
            limits.tag_bytes > 0 and limits.tag_bytes <= 16 * 1024 and
            limits.work > 0 and limits.work <= 16_000_000;
    }
};

const max_width = 64;
const Cell = struct { pos: u6, value: Text };
const Pattern = struct { pos: usize, value: Text };
const CellContext = struct {
    pub fn hash(_: CellContext, cell: Cell) u32 {
        return @truncate(std.hash.Wyhash.hash(cell.pos, cell.value));
    }

    pub fn eql(_: CellContext, left: Cell, right: Cell, _: usize) bool {
        return left.pos == right.pos and http.equal(left.value, right.value);
    }
};
const Index = std.ArrayHashMapUnmanaged(Cell, void, CellContext, true);

const Row = struct {
    tags: std.StringArrayHashMapUnmanaged(void) = .empty,
    index: Index = .empty,
    active: ?u64 = null,

    fn contains(row: Row, pattern: Pattern) bool {
        return row.index.contains(.{ .pos = @intCast(pattern.pos), .value = pattern.value });
    }

    fn addIndex(row: *Row, allocator: Allocator, parts: []const Text) Error!void {
        for (parts, 0..) |value, pos| {
            if (value.len == 0) continue;
            try row.index.put(allocator, .{ .pos = @intCast(pos), .value = value }, {});
        }
    }

    fn removeIndex(row: *Row, parts: []const Text) void {
        for (parts, 0..) |value, pos| {
            if (value.len == 0) continue;
            _ = row.index.swapRemove(.{ .pos = @intCast(pos), .value = value });
        }
    }
};

const Stored = struct {
    version: u8,
    width: ?u7,
    disjuncts: ?[]const u64,
    rows: []const StoredRow,

    const StoredRow = struct {
        key: Text,
        tags: []const Text,
        index: []const Cell,
        active: ?u64,
    };
};

/// Owns no separate lifetime. The allocator is an arena for one durable receipt.
pub const State = struct {
    allocator: Allocator,
    limits: Limits,
    remaining_work: usize,
    width: ?u7 = null,
    disjuncts: ?[]const u64 = null,
    rows: std.StringArrayHashMapUnmanaged(Row) = .empty,
    dirty: bool = false,

    pub fn empty(allocator: Allocator, limits: Limits) State {
        return .{ .allocator = allocator, .limits = limits, .remaining_work = limits.work };
    }

    /// Encoded collection keys and component bytes live in the receipt arena.
    pub fn decode(allocator: Allocator, limits: Limits, bytes: Text, key_limit: usize) Error!State {
        if (bytes.len > limits.state_bytes) return error.MembershipLimit;
        json.preflight(allocator, bytes, .{ .max_frame = limits.state_bytes, .max_depth = 8, .max_tokens = limits.state_bytes }) catch |err|
            return if (err == error.OutOfMemory) error.OutOfMemory else error.InvalidMembership;
        const data = std.json.parseFromSliceLeaky(Stored, allocator, bytes, .{ .allocate = .alloc_always }) catch |err|
            return if (err == error.OutOfMemory) error.OutOfMemory else error.InvalidMembership;
        if (data.version != 1 or data.rows.len > limits.rows) return error.InvalidMembership;
        if (data.width) |width| if (width == 0 or width > max_width) return error.InvalidMembership;
        if (data.disjuncts) |sets| {
            if (sets.len > limits.row_tags) return error.InvalidMembership;
            for (sets) |set| if (!maskWithin(set, data.width)) return error.InvalidMembership;
        }

        var state = empty(allocator, limits);
        state.width = data.width;
        state.disjuncts = data.disjuncts;
        var candidates: Row = .{};
        defer candidates.index.deinit(allocator);
        for (data.rows) |row| {
            if (row.key.len == 0 or row.key.len > key_limit or !std.unicode.utf8ValidateSlice(row.key) or
                row.tags.len > limits.row_tags or row.index.len > limits.row_tags * max_width or
                (row.active != null and !maskWithin(row.active.?, data.width))) return error.InvalidMembership;
            const entry = try state.rows.getOrPut(allocator, row.key);
            if (entry.found_existing) return error.InvalidMembership;
            entry.value_ptr.* = .{ .active = row.active };
            candidates.index.clearRetainingCapacity();
            for (row.tags) |tag| {
                const components = split(tag);
                if (state.width == null or !validTag(tag, limits.tag_bytes) or components.len != state.width.?)
                    return error.InvalidMembership;
                const admitted = try entry.value_ptr.tags.getOrPut(allocator, tag);
                if (admitted.found_existing) return error.InvalidMembership;
                try candidates.addIndex(allocator, components.slice());
            }
            for (row.index) |cell| {
                // Removals may omit cells that another tag still supplies,
                // but the decoder refuses invented cells and duplicates.
                if (!candidates.index.swapRemove(cell)) return error.InvalidMembership;
                try entry.value_ptr.index.put(allocator, cell, {});
            }
        }
        return state;
    }

    pub fn encode(state: *const State) Error!Text {
        const records = try state.allocator.alloc(Stored.StoredRow, state.rows.count());
        defer state.allocator.free(records);
        for (state.rows.keys(), state.rows.values(), records) |key, row, *record| record.* = .{
            .key = key,
            .tags = row.tags.keys(),
            .index = row.index.keys(),
            .active = row.active,
        };
        const document: Stored = .{
            .version = 1,
            .width = state.width,
            .disjuncts = state.disjuncts,
            .rows = records,
        };
        var count_buffer: [256]u8 = undefined;
        var count: std.Io.Writer.Discarding = .init(&count_buffer);
        std.json.Stringify.value(document, .{}, &count.writer) catch return error.MembershipLimit;
        const size = count.fullCount();
        if (size > state.limits.state_bytes) return error.MembershipLimit;
        const buffer = try state.allocator.alloc(u8, @intCast(size));
        errdefer state.allocator.free(buffer);
        var writer = std.Io.Writer.fixed(buffer);
        std.json.Stringify.value(document, .{}, &writer) catch return error.MembershipLimit;
        return writer.buffered();
    }

    /// The decoder handles only these arrays. Their presence, including an
    /// empty array, starts the source's tag update path.
    pub fn relevant(headers: Json) bool {
        return batch.field(headers, "tags") != null or batch.field(headers, "removed_tags") != null;
    }

    pub fn change(state: *State, key: Text, headers: Json) Error!void {
        if (!relevant(headers)) return;
        const row = try state.getRow(key);
        if (batch.field(headers, "tags")) |values| {
            if (values != .array or values.array.items.len > state.limits.row_tags) return error.MembershipLimit;
            const derive = state.disjuncts == null;
            const sets = if (derive) try state.allocator.alloc(u64, values.array.items.len) else null;
            for (values.array.items, 0..) |value, ordinal| {
                const tag = if (value == .string) value.string else return error.InvalidMembership;
                const components = try state.parts(tag);
                if (state.width == null) state.width = @intCast(components.len);
                if (components.len != state.width.?) return error.InvalidMembership;
                if (sets) |positions| positions[ordinal] = mask(components.slice());
                try state.add(row, tag);
            }
            if (sets) |positions| state.disjuncts = positions;
        }
        if (batch.field(headers, "removed_tags")) |values| {
            if (values != .array or values.array.items.len > state.limits.row_tags) return error.MembershipLimit;
            if (state.width != null) for (values.array.items) |value| {
                const tag = if (value == .string) value.string else return error.InvalidMembership;
                const components = try state.parts(tag);
                if (components.len != state.width.?) return error.InvalidMembership;
                row.removeIndex(components.slice());
                _ = row.tags.swapRemove(tag);
            };
        }
        if (batch.field(headers, "active_conditions")) |values| {
            if (values != .array or values.array.items.len > max_width) return error.InvalidMembership;
            if (values.array.items.len != 0) {
                var active: u64 = 0;
                for (values.array.items, 0..) |value, pos| {
                    if (value != .bool) return error.InvalidMembership;
                    if (value.bool) active |= @as(u64, 1) << @as(u6, @intCast(pos));
                }
                if (!maskWithin(active, state.width)) return error.InvalidMembership;
                row.active = active;
            }
        }
        state.dirty = true;
    }

    pub fn remove(state: *State, key: Text) void {
        if (state.rows.swapRemove(key)) state.dirty = true;
    }

    pub fn move(state: *State, output: Allocator, headers: Json) Error![]const Text {
        const label = batch.string(headers, "event") orelse return error.InvalidMembership;
        const outward = http.equal(label, "move-out");
        if (!outward and !http.equal(label, "move-in")) return error.InvalidMembership;
        if (state.width == null) return &.{};

        const patterns = batch.field(headers, "patterns") orelse return error.InvalidMembership;
        if (patterns != .array) return error.InvalidMembership;
        var removed: std.ArrayList(Text) = .empty;
        for (patterns.array.items) |item| {
            const index = batch.field(item, "pos") orelse return error.InvalidMembership;
            const pos = json.integer(index) catch return error.InvalidMembership;
            if (pos < 0) return error.InvalidMembership;
            const value = batch.string(item, "value") orelse return error.InvalidMembership;
            if (!http.validText(value) or value.len > state.limits.tag_bytes) return error.InvalidMembership;
            // The positional index has no entry for out-of-width patterns.
            if (pos >= state.width.?) continue;
            const pattern: Pattern = .{ .pos = @intCast(pos), .value = value };
            try state.applyPattern(output, &removed, pattern, outward);
        }
        return removed.toOwnedSlice(output);
    }

    fn applyPattern(state: *State, output: Allocator, removed: *std.ArrayList(Text), pattern: Pattern, outward: bool) Error!void {
        var index: usize = 0;
        while (index < state.rows.count()) {
            const row = &state.rows.values()[index];
            try state.spend(1);
            if (!row.contains(pattern)) {
                index += 1;
                continue;
            }
            const bit: u64 = @as(u64, 1) << @as(u6, @intCast(pattern.pos));
            if (!outward) {
                if (row.active) |active| {
                    row.active = active | bit;
                    state.dirty = true;
                }
                index += 1;
                continue;
            }
            if (try state.moveOut(row, pattern, bit)) {
                const key = state.rows.keys()[index];
                try removed.append(output, key);
                state.rows.swapRemoveAt(index);
            } else index += 1;
            state.dirty = true;
        }
    }

    fn moveOut(state: *State, row: *Row, pattern: Pattern, bit: u64) Error!bool {
        if (row.active != null and state.disjuncts != null) {
            row.active = row.active.? & ~bit;
            try state.spend(state.disjuncts.?.len);
            for (state.disjuncts.?) |disjunct| if ((row.active.? & disjunct) == disjunct) return false;
            return true;
        }
        var index: usize = 0;
        while (index < row.tags.count()) {
            const components = try state.parts(row.tags.keys()[index]);
            const values = components.slice();
            if (values[pattern.pos].len != 0 and http.equal(values[pattern.pos], pattern.value)) {
                row.removeIndex(values);
                row.tags.swapRemoveAt(index);
            } else index += 1;
        }
        return row.tags.count() == 0;
    }

    fn getRow(state: *State, key: Text) Error!*Row {
        if (state.rows.getPtr(key)) |present| return present;
        if (state.rows.count() == state.limits.rows) return error.MembershipLimit;
        const owned = try state.allocator.dupe(u8, key);
        const entry = try state.rows.getOrPut(state.allocator, owned);
        entry.value_ptr.* = .{};
        return entry.value_ptr;
    }

    fn add(state: *State, row: *Row, tag: Text) Error!void {
        if (row.tags.getKey(tag)) |existing| {
            // A repeat can restore entries another tag's removal cleared.
            try row.addIndex(state.allocator, split(existing).slice());
            return;
        }
        if (row.tags.count() == state.limits.row_tags) return error.MembershipLimit;
        const owned = try state.allocator.dupe(u8, tag);
        try row.tags.put(state.allocator, owned, {});
        try row.addIndex(state.allocator, split(owned).slice());
    }

    fn parts(state: *State, tag: Text) Error!Parts {
        if (!validTag(tag, state.limits.tag_bytes)) return error.InvalidMembership;
        const components = split(tag);
        if (components.len > max_width) return error.MembershipLimit;
        try state.spend(1 + components.len);
        return components;
    }

    fn spend(state: *State, count: usize) Error!void {
        if (count > state.remaining_work) return error.MembershipLimit;
        state.remaining_work -= count;
    }
};

const Parts = struct {
    fields: [max_width]Text = undefined,
    len: usize = 0,

    fn slice(parts: *const Parts) []const Text {
        return parts.fields[0..parts.len];
    }
};

fn split(tag: Text) Parts {
    var result: Parts = .{};
    var parts = std.mem.splitScalar(u8, tag, '/');
    while (parts.next()) |value| {
        if (result.len == max_width) {
            result.len += 1;
            return result;
        }
        result.fields[result.len] = value;
        result.len += 1;
    }
    return result;
}

fn mask(parts: []const Text) u64 {
    var bits: u64 = 0;
    for (parts, 0..) |value, pos| {
        if (value.len != 0) bits |= @as(u64, 1) << @as(u6, @intCast(pos));
    }
    return bits;
}

fn maskWithin(bits: u64, width: ?u7) bool {
    const value = width orelse return bits == 0;
    return value == max_width or bits >> @as(u6, @intCast(value)) == 0;
}

fn validTag(tag: Text, limit: usize) bool {
    return tag.len <= limit and http.validText(tag);
}

test "Electric membership restores the last DNF bit and rejects invented index entries" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const memory = arena.allocator();
    var raw: [512]u8 = undefined;
    var input: std.Io.Writer = .fixed(&raw);
    try input.writeAll("{\"tags\":[\"");
    try input.splatByteAll('/', 63);
    try input.writeAll("last\"],\"active_conditions\":[");
    try input.splatBytesAll("false,", 63);
    try input.writeAll("true]}");
    const headers = try std.json.parseFromSliceLeaky(Json, memory, input.buffered(), .{});
    var fresh = State.empty(memory, .{});
    try fresh.change("s:key", headers);
    const encoded = try fresh.encode();
    var restored = try State.decode(memory, .{}, encoded, 4096);
    try std.testing.expectEqual(@as(?u7, 64), restored.width);
    try std.testing.expectEqual(@as(?u64, 1 << 63), restored.rows.get("s:key").?.active);
    try std.testing.expectEqualSlices(u64, &.{1 << 63}, restored.disjuncts.?);
    const move_out = try std.json.parseFromSliceLeaky(Json, memory, "{\"event\":\"move-out\",\"patterns\":[{\"pos\":63,\"value\":\"last\"}]}", .{});
    const removed = try restored.move(memory, move_out);
    try std.testing.expectEqualDeep(@as([]const Text, &.{"s:key"}), removed);
    try std.testing.expectEqual(@as(usize, 0), restored.rows.count());

    const corrupt = "{\"version\":1,\"width\":1,\"disjuncts\":[1],\"rows\":[" ++
        "{\"key\":\"s:key\",\"tags\":[\"known\"],\"index\":[{\"pos\":0,\"value\":\"invented\"}],\"active\":1}]}";
    try std.testing.expectError(error.InvalidMembership, State.decode(memory, .{}, corrupt, 4096));
}
