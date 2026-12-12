//! Electric 1.5.28 snapshot visibility and a bounded durable on-demand record.
const std = @import("std");
const batch = @import("batch.zig");
const http = @import("http.zig");
const json = @import("../rpc/json.zig");
const progressive = @import("progressive.zig");
const client = @import("client.zig");

const Allocator = std.mem.Allocator;
const Text = []const u8;
const Json = batch.Json;
pub const Error = Allocator.Error || error{ InvalidSnapshotEvidence, SnapshotLimit, SnapshotConflict };
pub const Digest = [32]u8;

pub const Limits = struct {
    state_bytes: usize = 16 * 1024 * 1024,
    leases: usize = 64,
    keys: usize = 100_000,
    receipts: usize = 4096,
    work: usize = 2_000_000,

    pub fn valid(limits: Limits) bool {
        return limits.state_bytes >= 128 and limits.state_bytes <= 64 * 1024 * 1024 and
            limits.leases != 0 and limits.leases <= 1024 and
            limits.keys != 0 and limits.keys <= 400_000 and
            limits.receipts != 0 and limits.receipts <= 65_536 and
            limits.work != 0 and limits.work <= 32_000_000;
    }
};

pub const Anchor = struct {
    ticket: progressive.Ticket,
    revision: u64,
    frontier: ?client.Position,
};

pub const Receipt = struct { revision: u64, rows: usize };
pub const Outcome = union(enum) { installed: Receipt, replay: Receipt, stale };

pub const Replay = struct { id: Digest, payload: Digest, receipt: Receipt };

pub const Lease = struct {
    mark: u64,
    xmin: u64,
    xmax: u64,
    xip: []const u64,
    database_lsn: u64,
    keys: []const Text,

    fn visible(lease: Lease, xid: i128) bool {
        return xid < lease.xmin or (xid < lease.xmax and
            std.sort.binarySearch(u64, lease.xip, @as(u64, @intCast(xid)), orderU64) == null);
    }

    fn has(lease: Lease, key: Text) bool {
        return std.sort.binarySearch(Text, lease.keys, key, orderText) != null;
    }
};

pub const State = struct {
    generation: u64,
    remaining_work: usize,
    leases: std.ArrayList(Lease) = .empty,
    receipts: std.ArrayList(Replay) = .empty,
    key_count: usize = 0,
    dirty: bool = false,

    pub fn empty(generation: u64, limits: Limits) State {
        return .{ .generation = generation, .remaining_work = limits.work };
    }

    /// Map the wire XID to the nearest epoch in signed modulo-2^32 space.
    /// i128 retains either end of the JS BigInt range before comparison.
    pub fn xid8(xid: u32, reference: u64) i128 {
        const delta: i32 = @bitCast(xid -% @as(u32, @truncate(reference)));
        return @as(i128, reference) + delta;
    }

    fn latest(txids: []const u32, reference: u64) i128 {
        var result: i128 = -1;
        for (txids) |xid| result = @max(result, xid8(xid, reference));
        return result;
    }

    /// The allocator is the receipt's arena, including all retained key bytes.
    pub fn add(state: *State, allocator: Allocator, limits: Limits, key_bytes: usize, metadata: progressive.Metadata, keys: []const Text) Error!void {
        const mark = std.math.cast(u64, metadata.snapshot_mark) orelse return error.InvalidSnapshotEvidence;
        const xmin = try decimal(metadata.xmin);
        const xmax = try decimal(metadata.xmax);
        const lsn = try decimal(metadata.database_lsn);
        if (mark > json.max_safe_integer or xmax < xmin) return error.InvalidSnapshotEvidence;
        if (keys.len > limits.keys or metadata.xip_list.len > batch.max_messages) return error.SnapshotLimit;

        var existing: ?usize = null;
        for (state.leases.items, 0..) |lease, index| if (lease.mark == mark) {
            existing = index;
            break;
        };
        if (existing == null and state.leases.items.len == limits.leases) return error.SnapshotLimit;
        const xip = try allocator.alloc(u64, metadata.xip_list.len);
        for (metadata.xip_list, xip) |text, *slot| slot.* = try decimal(text);
        std.mem.sort(u64, xip, {}, std.sort.asc(u64));

        const items = try allocator.dupe(Text, keys);
        std.mem.sort(Text, items, {}, lessText);
        var used: usize = 0;
        for (items) |key| {
            if (!validKey(key, key_bytes)) return error.InvalidSnapshotEvidence;
            if (used != 0 and http.equal(key, items[used - 1])) continue;
            items[used] = try allocator.dupe(u8, key);
            used += 1;
        }
        const prior = if (existing) |index| state.leases.items[index].keys.len else 0;
        if (used > limits.keys - (state.key_count - prior)) return error.SnapshotLimit;
        const lease: Lease = .{
            .mark = mark,
            .xmin = xmin,
            .xmax = xmax,
            .xip = xip,
            .database_lsn = lsn,
            .keys = items[0..used],
        };
        if (existing) |index| {
            state.leases.items[index] = lease;
        } else try state.leases.append(allocator, lease);
        state.key_count = state.key_count - prior + used;
        state.dirty = true;
    }

    pub fn lastSeen(state: *State, lsn: u64) void {
        var index: usize = 0;
        while (index < state.leases.items.len) {
            if (state.leases.items[index].database_lsn <= lsn) {
                state.removeAt(index);
            } else index += 1;
        }
    }

    /// Expiry from an XID applies across all leases regardless of row key.
    pub fn reject(state: *State, key: Text, txids: []const u32) bool {
        if (txids.len == 0) return false;
        var rejected = false;
        var index: usize = 0;
        while (index < state.leases.items.len) {
            const lease = state.leases.items[index];
            const xid = latest(txids, lease.xmax);
            if (xid >= lease.xmax) {
                state.removeAt(index);
                continue;
            }
            if (!rejected and lease.has(key) and lease.visible(xid)) rejected = true;
            index += 1;
        }
        return rejected;
    }

    /// Applied to the received log in source order. A change's LSN retires
    /// leases before resolving its XIDs. Boundary LSNs still take effect even
    /// when a caller suppresses delivery of an up-to-date replay.
    pub fn observe(state: *State, headers: Json, key: ?Text) Error!bool {
        if (key) |wire_key| {
            const lsn = if (batch.string(headers, "lsn")) |text| try decimal(text) else null;
            const ids: []const Json = if (batch.field(headers, "txids")) |value|
                if (value == .array) value.array.items else return error.InvalidSnapshotEvidence
            else
                &.{};
            var txids: [4096]u32 = undefined;
            if (ids.len > txids.len) return error.SnapshotLimit;
            for (ids, txids[0..ids.len]) |item, *xid| {
                const number = json.integer(item) catch return error.InvalidSnapshotEvidence;
                if (number < 0) return error.InvalidSnapshotEvidence;
                xid.* = @truncate(@as(u64, @intCast(number)));
            }
            const leases = state.leases.items.len;
            const wal_work = if (lsn != null) leases else 0;
            try state.spend(wal_work + ids.len * (1 + leases));
            if (lsn) |point| state.lastSeen(point);
            return state.reject(wire_key, txids[0..ids.len]);
        }
        if (batch.string(headers, "control")) |control| {
            if (http.equal(control, "up-to-date")) {
                if (batch.string(headers, "global_last_seen_lsn")) |text| {
                    const lsn = try decimal(text);
                    try state.spend(state.leases.items.len);
                    state.lastSeen(lsn);
                }
            }
        }
        return false;
    }

    pub fn find(state: *const State, id: Digest) ?Replay {
        for (state.receipts.items) |entry| if (std.mem.eql(u8, &entry.id, &id)) return entry;
        return null;
    }

    pub fn record(state: *State, allocator: Allocator, limits: Limits, replay: Replay) Error!void {
        if (state.find(replay.id) != null) return error.SnapshotConflict;
        if (state.receipts.items.len == limits.receipts) return error.SnapshotLimit;
        try state.receipts.append(allocator, replay);
        state.dirty = true;
    }

    fn spend(state: *State, amount: usize) Error!void {
        if (amount > state.remaining_work) return error.SnapshotLimit;
        state.remaining_work -= amount;
    }

    fn removeAt(state: *State, index: usize) void {
        const removed = state.leases.swapRemove(index);
        state.key_count -= removed.keys.len;
        state.dirty = true;
    }

    const Wire = struct {
        version: u8,
        generation: u64,
        leases: []const Lease,
        receipts: []const Replay,
    };

    pub fn encode(state: *const State, allocator: Allocator, limit: usize) Error![]u8 {
        const wire: Wire = .{
            .version = 1,
            .generation = state.generation,
            .leases = state.leases.items,
            .receipts = state.receipts.items,
        };
        var scratch: [256]u8 = undefined;
        var counter: std.Io.Writer.Discarding = .init(&scratch);
        std.json.Stringify.value(wire, .{}, &counter.writer) catch return error.SnapshotLimit;
        if (counter.fullCount() > limit) return error.SnapshotLimit;
        const bytes = try allocator.alloc(u8, @intCast(counter.fullCount()));
        errdefer allocator.free(bytes);
        var output: std.Io.Writer = .fixed(bytes);
        std.json.Stringify.value(wire, .{}, &output) catch return error.SnapshotLimit;
        return bytes;
    }

    pub fn decode(allocator: Allocator, input: Text, limits: Limits, key_bytes: usize) Error!State {
        if (input.len > limits.state_bytes) return error.SnapshotLimit;
        json.preflight(allocator, input, .{ .max_frame = limits.state_bytes, .max_depth = 16, .max_tokens = limits.state_bytes }) catch |err|
            return if (err == error.OutOfMemory) error.OutOfMemory else error.InvalidSnapshotEvidence;
        const wire = std.json.parseFromSliceLeaky(Wire, allocator, input, .{ .allocate = .alloc_always }) catch |err|
            return if (err == error.OutOfMemory) error.OutOfMemory else error.InvalidSnapshotEvidence;
        if (wire.version != 1 or wire.leases.len > limits.leases or wire.receipts.len > limits.receipts)
            return error.InvalidSnapshotEvidence;
        var state = empty(wire.generation, limits);
        for (wire.leases, 0..) |lease, index| {
            if (lease.mark > json.max_safe_integer or lease.xmin > lease.xmax or lease.xip.len > batch.max_messages or
                lease.keys.len > limits.keys - state.key_count) return error.InvalidSnapshotEvidence;
            for (wire.leases[0..index]) |prior| if (prior.mark == lease.mark) return error.InvalidSnapshotEvidence;
            for (lease.xip, 0..) |xid, position| {
                if (position != 0 and xid < lease.xip[position - 1]) return error.InvalidSnapshotEvidence;
            }
            for (lease.keys, 0..) |key, position| {
                if (!validKey(key, key_bytes) or (position != 0 and !lessText({}, lease.keys[position - 1], key)))
                    return error.InvalidSnapshotEvidence;
            }
            state.key_count += lease.keys.len;
        }
        var ids: std.AutoHashMapUnmanaged(Digest, void) = .empty;
        defer ids.deinit(allocator);
        for (wire.receipts) |entry| {
            if (entry.receipt.revision <= state.generation or entry.receipt.rows > batch.max_messages) return error.InvalidSnapshotEvidence;
            const id = try ids.getOrPut(allocator, entry.id);
            if (id.found_existing) return error.InvalidSnapshotEvidence;
        }
        try state.leases.appendSlice(allocator, wire.leases);
        try state.receipts.appendSlice(allocator, wire.receipts);
        return state;
    }
};

fn validKey(key: Text, maximum: usize) bool {
    return key.len != 0 and key.len <= maximum and http.validText(key);
}

pub fn decimal(value: Text) Error!u64 {
    if (value.len == 0 or value.len > 20) return error.InvalidSnapshotEvidence;
    for (value) |digit| if (!std.ascii.isDigit(digit)) return error.InvalidSnapshotEvidence;
    return std.fmt.parseInt(u64, value, 10) catch error.InvalidSnapshotEvidence;
}

fn orderText(key: Text, item: Text) std.math.Order {
    return std.mem.order(u8, key, item);
}

fn lessText(_: void, left: Text, right: Text) bool {
    return orderText(left, right) == .lt;
}

fn orderU64(key: u64, item: u64) std.math.Order {
    return std.math.order(key, item);
}

test "Electric SnapshotTracker matches pinned wrapped-XID and replaced-mark lease decisions" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var pending = State.empty(0, .{});
    try pending.add(allocator, .{}, 32, .{
        .snapshot_mark = 1,
        .xmin = "4294967300",
        .xmax = "4294967310",
        .database_lsn = "100",
        .xip_list = &.{"4294967307"},
    }, &.{"row"});
    var decisions: [11]bool = undefined;
    decisions[0] = pending.reject("row", &.{2});
    decisions[1] = pending.reject("row", &.{11});
    decisions[2] = pending.reject("row", &.{ 5, 9 });
    decisions[3] = pending.reject("elsewhere", &.{14});
    decisions[4] = pending.reject("row", &.{2});
    try pending.add(allocator, .{}, 32, .{
        .snapshot_mark = 6,
        .xmin = "80",
        .xmax = "99",
        .database_lsn = "100",
        .xip_list = &.{},
    }, &.{"row"});
    try pending.add(allocator, .{}, 32, .{
        .snapshot_mark = 6,
        .xmin = "100",
        .xmax = "120",
        .database_lsn = "200",
        .xip_list = &.{"110"},
    }, &.{"row"});
    try pending.add(allocator, .{}, 32, .{
        .snapshot_mark = 7,
        .xmin = "100",
        .xmax = "125",
        .database_lsn = "150",
        .xip_list = &.{},
    }, &.{"other"});
    const persisted = try pending.encode(allocator, (Limits{}).state_bytes);
    pending = try State.decode(allocator, persisted, .{}, 32);

    pending.lastSeen(100);
    decisions[5] = pending.reject("row", &.{90});
    decisions[6] = pending.reject("row", &.{110});
    decisions[7] = pending.reject("other", &.{119});
    pending.lastSeen(150);
    decisions[8] = pending.reject("other", &.{119});
    decisions[9] = pending.reject("row", &.{119});
    pending.lastSeen(200);
    decisions[10] = pending.reject("row", &.{119});
    try std.testing.expectEqualDeep([11]bool{ true, false, true, false, false, true, false, true, false, true, false }, decisions);
    try std.testing.expectEqual(@as(usize, 0), pending.key_count);
}

test "Electric SnapshotTracker applies change WAL and control watermarks in message order" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var pending = State.empty(0, .{});
    const metadata: progressive.Metadata = .{
        .snapshot_mark = 1,
        .xmin = "4294967300",
        .xmax = "4294967310",
        .database_lsn = "100",
        .xip_list = &.{},
    };
    try pending.add(allocator, .{}, 32, metadata, &.{"wire/a"});
    const first = try std.json.parseFromSliceLeaky(Json, allocator, "{\"txids\":[2],\"lsn\":\"99\"}", .{});
    const boundary = try std.json.parseFromSliceLeaky(Json, allocator, "{\"control\":\"up-to-date\",\"global_last_seen_lsn\":\"100\"}", .{});
    const later = try std.json.parseFromSliceLeaky(Json, allocator, "{\"txids\":[2],\"lsn\":\"100\"}", .{});
    try std.testing.expect(try pending.observe(first, "wire/a"));
    try std.testing.expect(!try pending.observe(boundary, null));
    try std.testing.expect(!try pending.observe(first, "wire/a"));
    try pending.add(allocator, .{}, 32, metadata, &.{"wire/a"});
    try std.testing.expect(!try pending.observe(later, "wire/a"));
    try std.testing.expectEqual(@as(i128, 1) << 64, State.xid8(0, std.math.maxInt(u64)));
    try std.testing.expectEqual(@as(i128, -1), State.xid8(std.math.maxInt(u32), 0));

    var bounded = State.empty(0, .{ .work = 1 });
    try bounded.add(allocator, .{}, 32, metadata, &.{"wire/a"});
    try std.testing.expectError(error.SnapshotLimit, bounded.observe(later, "wire/a"));
    try std.testing.expect(bounded.reject("wire/a", &.{2}));
}
