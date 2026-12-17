//! The reservation cache model includes durable seeding and quiescent resets.
const std = @import("std");
const smithers = @import("smithers");
const Reservations = smithers.journal_upstream_store.Reservations;
const max_sequence = smithers.journal.max_sequence;
const testing = std.testing;
const names = [_][]const u8{ "first", "second" };
const commands = 96;

const Model = struct {
    next_run: ?u64 = null,
    sources: [2]Source = @splat(.{}),

    const Source = struct { next: u64 = 0, seeded: bool = false };
};

fn trace(bytes: []const u8) !void {
    const io = testing.io;
    var cache = try Reservations.init(testing.allocator, .{ .runs = 2, .producers = 4 });
    defer cache.deinit();
    var runs: [2]Model = @splat(.{});
    const bounds = [_]u64{ 0, 1, 7, 61, max_sequence - 1, max_sequence, max_sequence + 1, std.math.maxInt(u64) };
    var previous: u8 = 0;
    for (bytes[0..@min(bytes.len, commands)]) |value| {
        const run: u1 = @truncate(value >> 3);
        const producer: u1 = @truncate(value >> 4);
        const model = &runs[run];
        const source = &model.sources[producer];
        const id = names[run];
        const name = names[producer];
        const coordinate = bounds[value >> 5];
        switch (@as(u3, @truncate(value))) {
            0, 1, 2, 3 => |verb| {
                const explicit = if (verb == 0) coordinate else null;
                const durable_source: ?u64 = if (verb == 1 or verb == 3) bounds[previous & 7] else null;
                const durable_run = bounds[previous >> 5];
                const observed = cache.reserve(io, id, name, explicit, .{ .seq = durable_run, .source_seq = durable_source });
                const run_seq = @max(model.next_run orelse 0, durable_run);
                const source_seq = explicit orelse @max(source.next, durable_source orelse 0);
                const can_allocate = explicit != null or durable_source != null or source.seeded;
                if (!can_allocate or run_seq > max_sequence or source_seq > max_sequence) {
                    try testing.expectError(error.InvalidEvent, observed);
                } else {
                    const reserved = try observed;
                    try testing.expectEqual(run_seq, reserved.seq);
                    try testing.expectEqual(source_seq, reserved.source_seq);
                    model.next_run = run_seq + 1;
                    if (source.next <= source_seq) source.next = source_seq + 1;
                    source.seeded = source.seeded or durable_source != null;
                }
            },
            4 => {
                cache.forget(io, id);
                model.* = .{};
            },
            5 => {
                cache.observe(io, id, coordinate);
                if (model.next_run) |next| model.next_run = @max(next, coordinate +| 1);
            },
            6, 7 => |verb| {
                const explicit: ?u64 = if (verb == 6) coordinate else null;
                const cached = try cache.cachedFloors(io, id, name, explicit);
                if (model.next_run != null and (explicit != null or source.seeded)) {
                    try testing.expectEqual(model.next_run.?, cached.?.seq);
                    try testing.expectEqual(if (explicit != null) null else @as(?u64, source.next), cached.?.source_seq);
                } else try testing.expect(cached == null);
            },
        }
        previous = value;
    }
}

fn generated(_: void, smith: *testing.Smith) !void {
    if (smith.in) |seed| return trace(seed);
    var bytes: [commands]u8 = undefined;
    try trace(bytes[0..smith.slice(&bytes)]);
}

test "reservation traces match seeded and speculative producer floors" {
    try testing.fuzz({}, generated, .{ .corpus = &.{ "\x00\x07\x01\x07\x04\x07", "\x60\x61\x67\x85\x01\x04\x02\x01\x07" } });
    var prng = std.Random.DefaultPrng.init(0x52455345525645);
    var bytes: [commands]u8 = undefined;
    for (0..128) |_| {
        prng.random().bytes(&bytes);
        try trace(&bytes);
    }
}

test "concurrent reservations allocate disjoint producer and run coordinates" {
    const workers = 6;
    const per_worker = 16;
    const Worker = struct {
        values: [per_worker]u64 = undefined,
        result: ?anyerror!void = null,

        fn run(worker: *@This(), io: std.Io, cache: *Reservations) void {
            worker.result = worker.reserve(io, cache);
        }

        fn reserve(worker: *@This(), io: std.Io, cache: *Reservations) !void {
            for (&worker.values) |*value| {
                const coordinate = try cache.reserve(io, "shared", "producer", null, .{ .seq = 0, .source_seq = 0 });
                try testing.expectEqual(coordinate.seq, coordinate.source_seq);
                value.* = coordinate.seq;
            }
        }
    };
    const io = testing.io;
    var cache = try Reservations.init(testing.allocator, .{});
    defer cache.deinit();
    var group: std.Io.Group = .init;
    defer group.cancel(io);
    var results: [workers]Worker = @splat(.{});
    for (&results) |*worker| try group.concurrent(io, Worker.run, .{ worker, io, &cache });
    try group.await(io);
    var seen: [workers * per_worker]bool = @splat(false);
    for (results) |worker| {
        try (worker.result orelse return error.MissingWorker);
        for (worker.values) |value| {
            try testing.expect(value < seen.len and !seen[@intCast(value)]);
            seen[@intCast(value)] = true;
        }
    }
}
