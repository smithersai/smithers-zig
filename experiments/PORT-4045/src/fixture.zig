//! Deterministic run histories written through the original RunStore.
//!
//! fixture seed  --state <db> --sqlite-library <lib> --runs <n> [--bytes <mean state bytes>]
//! fixture churn --state <db> --sqlite-library <lib> --seconds <n> --rate <commits per second>
//! fixture write --state <db> --sqlite-library <lib> --commits <n>
const std = @import("std");
const smithers = @import("smithers");
const State = @import("state.zig").State;
const runs = smithers.run_store;
const engine = smithers.engine;
const Allocator = std.mem.Allocator;

const flows = [_][]const u8{
    "triage-issues", "review-pr",      "nightly-eval", "release-notes",   "dependency-bump", "docs-sync",
    "flaky-hunt",    "migrate-schema", "backfill",     "incident-digest",
    "naïve-β/flow",
    "quote\"d flow",
};
const epoch: i64 = 1_790_000_000_000;
const owner: runs.OwnerId = .{ .host_id = "fixture-host", .pid = 4045, .nonce = "fixture" };
const lorem = "The agent read the file, proposed a patch, ran the checks and recorded what it saw. ";

const Clock = struct {
    ms: i64,
    fn now(context: ?*anyopaque, _: std.Io) i64 {
        const clock: *const Clock = @ptrCast(@alignCast(context.?));
        return clock.ms;
    }
};

const Kind = enum { completed, failed, cancelled, approval, parked, running, accepted };

/// Most history settled long ago. A small share needs a person.
fn kindOf(random: std.Random) Kind {
    return switch (random.uintLessThan(u32, 1000)) {
        0...1 => .approval,
        2...4 => .parked,
        5...7 => .running,
        8...9 => .accepted,
        10...19 => .cancelled,
        20...49 => .failed,
        else => .completed,
    };
}

fn failureOf(arena: Allocator, random: std.Random) !std.json.Value {
    const n = random.uintLessThan(u32, 90_000) + 10_000;
    const text = switch (random.uintLessThan(u32, 20)) {
        0...8 => try std.fmt.allocPrint(arena, "{{\"_tag\":\"ActionTimeout\",\"message\":\"model call req-{x} exceeded {d} ms\"}}", .{ random.int(u64) | (1 << 63), n }),
        9...13 => try std.fmt.allocPrint(arena, "{{\"_tag\":\"RateLimited\",\"message\":\"seat {d} returned 429 after {d} attempts\"}}", .{ n, n % 7 + 1 }),
        14...16 => try std.fmt.allocPrint(arena, "{{\"code\":\"tests_failed\",\"message\":\"{d} of {d} checks failed in shard {d}\"}}", .{ n % 40, n, n % 9 }),
        17...18 => try std.fmt.allocPrint(arena, "{{\"_tag\":\"ActionTimeout\",\"message\":\"sandbox {x} did not start\"}}", .{random.int(u64) | (1 << 63)}),
        else => try std.fmt.allocPrint(arena, "\"worker {d} lost its lease\"", .{n}),
    };
    return std.json.parseFromSliceLeaky(std.json.Value, arena, text, .{});
}

fn stateJson(arena: Allocator, random: std.Random, kind: Kind, settled: bool, mean: usize) ![]const u8 {
    const flow = flows[@min(random.uintLessThan(usize, flows.len), random.uintLessThan(usize, flows.len))];
    const length = 64 + random.uintLessThan(usize, mean) + if (random.uintLessThan(u32, 50) == 0) mean * 6 else 0;
    const body = try arena.alloc(u8, length);
    for (body, 0..) |*byte, i| byte.* = lorem[(i + length) % lorem.len];
    var payload: std.json.ObjectMap = .empty;
    try payload.put(arena, "prompt", .{ .string = body });
    try payload.put(arena, "status", .{ .string = "failed" }); // decoy for text matching
    const state: engine.State = .{
        .flowName = flow,
        .planDigest = "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        .payload = .{ .object = payload },
        .payloadDigest = "sha256:1111111111111111111111111111111111111111111111111111111111111111",
        .status = if (!settled) .pending else switch (kind) {
            .completed => .completed,
            .failed => .failed,
            .cancelled => .cancelled,
            .approval, .parked => .suspended,
            .running => .running,
            .accepted => .pending,
        },
        .result = if (settled and kind == .completed) .{ .string = "ok" } else null,
        .failure = if (settled and kind == .failed) try failureOf(arena, random) else null,
    };
    const text = try std.json.Stringify.valueAlloc(arena, state, .{});
    // Some hosts record flowId, which the listing prefers over flowName.
    if (random.uintLessThan(u32, 10) != 0) return text;
    return std.fmt.allocPrint(arena, "{{\"flowId\":\"hosted-{d}\",{s}", .{ random.uintLessThan(u32, 3), text[1..] });
}

const Seeder = struct {
    allocator: Allocator,
    io: std.Io,
    prefix: []const u8,
    next: usize,
    end: usize,
    mean: usize,
    prng: std.Random.DefaultPrng,

    fn batch(context: ?*anyopaque, tx: *smithers.database.Transaction) smithers.database.DatabaseError!void {
        const seeder: *Seeder = @ptrCast(@alignCast(context.?));
        seeder.fill(tx) catch |err| {
            std.log.err("seeding failed: {t}", .{err});
            return error.Constraint;
        };
    }

    fn fill(seeder: *Seeder, tx: *smithers.database.Transaction) !void {
        var arena_state: std.heap.ArenaAllocator = .init(seeder.allocator);
        defer arena_state.deinit();
        const backing: smithers.engine_store_sql.TransactionStore = .{ .transaction = tx };
        const stop = @min(seeder.end, seeder.next + 1000);
        while (seeder.next < stop) : (seeder.next += 1) {
            _ = arena_state.reset(.retain_capacity);
            const arena = arena_state.allocator();
            const random = seeder.prng.random();
            // Groups of eight share a timestamp, so ordering must break ties.
            var clock: Clock = .{ .ms = epoch + @as(i64, @intCast(seeder.next / 8)) * 1000 };
            const store: runs.RunStore = .{
                .allocator = arena,
                .io = seeder.io,
                .backend = backing.service(),
                .digest = .standard,
                .clock = .{ .context = &clock, .now_ms = Clock.now },
            };
            const id = try std.fmt.allocPrint(arena, "{s}-{d}-{x}", .{ seeder.prefix, seeder.next, random.int(u32) });
            const kind = kindOf(random);
            const initial = try stateJson(arena, random, kind, false, seeder.mean);
            if (random.uintLessThan(u32, 4) == 0) {
                try store.create(id, initial);
            } else try store.createLaunched(id, initial, .{
                .sequence = seeder.next,
                .actor = .{ .id = if (random.boolean()) "ana" else "github", .kind = "user" },
            });
            if (kind == .accepted) continue;
            clock.ms += 5;
            if (try store.claimAndOwn(id, .{}, owner, clock.ms, null) != .activated) return error.Unexpected;
            if (kind == .running) continue;
            const settled = try stateJson(arena, random, kind, true, seeder.mean);
            clock.ms += random.uintLessThan(u32, 600_000);
            const outcome: runs.TransitionOutcome = switch (kind) {
                .completed => try store.transitionOwned(id, owner, .completed, settled, .any),
                .failed => try store.transitionOwned(id, owner, .failed, settled, .any),
                .cancelled => cancelled: {
                    _ = try store.requestCancel(id, clock.ms);
                    break :cancelled try store.transitionOwned(id, owner, .cancelled, settled, .cancel_present);
                },
                .approval => try store.parkOwned(id, owner, settled, .any, .{ .reason = "approval", .token = "token", .request = "{}" }),
                .parked => try store.parkOwned(id, owner, settled, .any, .{ .reason = "cell-event" }),
                .running, .accepted => unreachable,
            };
            if (outcome != .transitioned) return error.Unexpected;
        }
    }
};

fn realMicros(io: std.Io) i64 {
    return std.Io.Clock.real.now(io).toMicroseconds();
}

fn wallClock(_: ?*anyopaque, io: std.Io) i64 {
    return std.Io.Clock.real.now(io).toMilliseconds();
}

/// Drives new runs from admission to failure while other runs send heartbeats.
/// One JSON line per failure records the instant its commit returned.
fn churn(allocator: Allocator, io: std.Io, state: *State, output: *std.Io.Writer, seconds: i64, rate: i64) !void {
    const backing: smithers.engine_store_sql.SqlStore = .{ .writer = &state.writer };
    var arena_state: std.heap.ArenaAllocator = .init(allocator);
    defer arena_state.deinit();
    var prng: std.Random.DefaultPrng = .init(77);
    const begin = realMicros(io);
    const beating = try std.fmt.allocPrint(allocator, "beat-{d}", .{begin});
    defer allocator.free(beating);
    var commits: i64 = 0;
    var failures: usize = 0;
    var active: ?[]const u8 = null;
    defer if (active) |id| allocator.free(id);
    while (true) {
        const due = begin + @divTrunc(commits * 1_000_000, rate);
        const now = realMicros(io);
        if (now - begin > seconds * 1_000_000) break;
        if (due > now) try io.sleep(.fromMicroseconds(due - now), .awake);
        _ = arena_state.reset(.retain_capacity);
        const arena = arena_state.allocator();
        const store: runs.RunStore = .{
            .allocator = arena,
            .io = io,
            .backend = backing.service(),
            .digest = .standard,
            .clock = .{ .context = null, .now_ms = wallClock },
        };
        const stamp = wallClock(null, io);
        if (commits == 0) try store.create(beating, try stateJson(arena, prng.random(), .running, false, 2000));
        if (commits == 0) _ = try store.claimAndOwn(beating, .{}, owner, stamp, null);
        switch (@mod(commits, 10)) {
            0 => {
                const id = try std.fmt.allocPrint(allocator, "live-{d}-{d}", .{ begin, commits });
                if (active) |old| allocator.free(old);
                active = id;
                try store.create(id, try stateJson(arena, prng.random(), .failed, false, 2000));
            },
            3 => _ = try store.claimAndOwn(active.?, .{}, owner, stamp, null),
            7 => {
                const settled = try stateJson(arena, prng.random(), .failed, true, 2000);
                if (try store.transitionOwned(active.?, owner, .failed, settled, .any) != .transitioned) return error.Unexpected;
                try output.print("{{\"run\":\"{s}\",\"committedUs\":{d}}}\n", .{ active.?, realMicros(io) });
                failures += 1;
            },
            else => _ = try store.heartbeat(beating, owner, stamp + @mod(commits, 1000), false),
        }
        commits += 1;
    }
    try output.print("{{\"commits\":{d},\"failures\":{d}}}\n", .{ commits, failures });
}

/// Heartbeat commits to one run, the most frequent write an engine makes.
fn writeCost(allocator: Allocator, io: std.Io, state: *State, output: *std.Io.Writer, commits: usize) !void {
    const backing: smithers.engine_store_sql.SqlStore = .{ .writer = &state.writer };
    var clock: Clock = .{ .ms = epoch * 2 };
    const store: runs.RunStore = .{
        .allocator = allocator,
        .io = io,
        .backend = backing.service(),
        .digest = .standard,
        .clock = .{ .context = &clock, .now_ms = Clock.now },
    };
    const id = try std.fmt.allocPrint(allocator, "write-{d}", .{realMicros(io)});
    defer allocator.free(id);
    {
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        var prng: std.Random.DefaultPrng = .init(1);
        try store.create(id, try stateJson(arena.allocator(), prng.random(), .running, false, 2000));
    }
    _ = try store.claimAndOwn(id, .{}, owner, clock.ms, null);
    const samples = try allocator.alloc(i64, commits);
    defer allocator.free(samples);
    for (samples) |*sample| {
        clock.ms += 1;
        const start = std.Io.Clock.awake.now(io);
        if (try store.heartbeat(id, owner, clock.ms, false) != .updated) return error.Unexpected;
        sample.* = start.durationTo(std.Io.Clock.awake.now(io)).toMicroseconds();
    }
    std.mem.sort(i64, samples, {}, std.sort.asc(i64));
    try output.print("{{\"commits\":{d},\"p50Us\":{d},\"p99Us\":{d}}}\n", .{ commits, samples[commits / 2], samples[commits * 99 / 100] });
}

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    var buffer: [4096]u8 = undefined;
    var stdout = std.Io.File.stdout().writerStreaming(init.io, &buffer);
    const output = &stdout.interface;
    const Flag = enum { state, @"sqlite-library", runs, bytes, seconds, rate, commits, prefix, relaxed };
    var values: std.EnumArray(Flag, ?[]const u8) = .initFill(null);
    if (args.len < 2 or args.len % 2 != 0) return error.UsageError;
    var i: usize = 2;
    while (i < args.len) : (i += 2) {
        if (!std.mem.startsWith(u8, args[i], "--")) return error.UsageError;
        values.set(std.meta.stringToEnum(Flag, args[i][2..]) orelse return error.UsageError, args[i + 1]);
    }
    var state: State = undefined;
    try state.init(init.gpa, init.io, values.get(.state) orelse return error.UsageError, values.get(.@"sqlite-library") orelse return error.UsageError, false);
    defer state.deinit();
    try state.run("PRAGMA journal_mode=WAL");
    if (std.mem.eql(u8, args[1], "seed")) {
        try state.run("PRAGMA synchronous=OFF");
        const count = try std.fmt.parseInt(usize, values.get(.runs) orelse return error.UsageError, 10);
        const from: usize = @intCast(try state.integer("SELECT count(*) FROM smithers_native_state"));
        var seeder: Seeder = .{
            .allocator = init.gpa,
            .io = init.io,
            .prefix = values.get(.prefix) orelse "run",
            .next = from,
            .end = from + count,
            .mean = try std.fmt.parseInt(usize, values.get(.bytes) orelse "2000", 10),
            .prng = .init(4045 + from),
        };
        while (seeder.next < seeder.end) try state.writer.write(.{ .context = &seeder, .run = Seeder.batch });
        try state.run("PRAGMA wal_checkpoint(TRUNCATE)");
        try output.print("{{\"runs\":{d}}}\n", .{seeder.end});
    } else if (std.mem.eql(u8, args[1], "churn")) {
        try churn(init.gpa, init.io, &state, output, try std.fmt.parseInt(i64, values.get(.seconds) orelse return error.UsageError, 10), try std.fmt.parseInt(i64, values.get(.rate) orelse return error.UsageError, 10));
    } else if (std.mem.eql(u8, args[1], "write")) {
        if (values.get(.relaxed) != null) try state.run("PRAGMA synchronous=OFF");
        try writeCost(init.gpa, init.io, &state, output, try std.fmt.parseInt(usize, values.get(.commits) orelse return error.UsageError, 10));
    } else return error.UsageError;
    try output.flush();
}
