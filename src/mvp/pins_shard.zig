//! Person-private hosted PinsShard over the native v2 sequencer.
const std = @import("std");
const db = @import("../database.zig");
const crypto = @import("../crypto.zig");
const canonical = @import("../canonical.zig");
const pins = @import("../app_state/pins.zig");
const json = @import("../rpc/json.zig");
const protocol = @import("shard_protocol.zig");
const authority = @import("shard.zig");

const Allocator = std.mem.Allocator;
pub const default_max_clock_skew_ms = 60_000;
pub const ClockError = std.Io.Cancelable || error{ClockUnavailable};
pub const Error = authority.Error || ClockError;
pub const Clock = struct {
    context: ?*const anyopaque = null,
    now_ms: *const fn (?*const anyopaque, std.Io) ClockError!u64,
};
pub const PinShardRefused = struct {
    _tag: []const u8 = "PinShardRefused",
    reason: enum { wrong_shard, wrong_origin, invalid, wrong_person, future_clock },
};
pub const SubmitResult = union(enum) { response: protocol.SubmitResult, refused: PinShardRefused };
pub const BackfillCommand = struct { id: []const u8, payload: protocol.Json };
pub const BackfillResult = struct {
    applied: usize,
    kept: usize,
    checked: bool,
    rejected: ?struct { index: usize, code: enum { invalid, wrong_person } } = null,
};
pub const State = struct {
    pins: pins.Pins,
    head: u64,

    pub fn deinit(state: *State) void {
        state.pins.deinit();
        state.* = undefined;
    }
};

/// The host binds one instance to an authenticated person and their concrete
/// shard. Database, wall clock, digest, and allocators are supplied by the host.
pub const PinsShard = struct {
    id: []const u8,
    person_id: []const u8,
    writer: *db.DurableWriter,
    digest: crypto.Digest,
    clock: Clock,
    max_clock_skew_ms: u64 = default_max_clock_skew_ms,

    pub fn initialize(service: *const PinsShard) Error!void {
        try service.binding();
        try (try service.journal()).initialize();
        const Schema = struct {
            shard: []const u8,

            fn install(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
                const request: *const @This() = @ptrCast(@alignCast(context.?));
                _ = try tx.execute("CREATE TABLE IF NOT EXISTS native_pins_backfill (shard TEXT PRIMARY KEY, checked_at INTEGER NOT NULL)", &.{}, null);
                var legacy: bool = false;
                _ = try tx.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'pins_shard_backfill'", &.{}, .{
                    .context = &legacy,
                    .row = exists,
                });
                if (!legacy) return;
                // A legacy Durable Object stores one shard, and its marker
                // therefore has no shard key. Multi-shard databases provide
                // no unambiguous owner for a legacy marker.
                _ = try tx.execute("INSERT OR IGNORE INTO native_pins_backfill (shard, checked_at) " ++
                    "SELECT ?1, checked_at FROM pins_shard_backfill WHERE id = 1 " ++
                    "AND EXISTS (SELECT 1 FROM shard_head WHERE shard = ?1) " ++
                    "AND NOT EXISTS (SELECT 1 FROM shard_head WHERE shard <> ?1)", &.{.{ .text = request.shard }}, null);
            }

            fn exists(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
                const found: *bool = @ptrCast(@alignCast(context.?));
                if (fields.len != 1 or fields[0].value != .integer) return error.Schema;
                found.* = true;
            }
        };
        var schema: Schema = .{ .shard = service.id };
        try service.writer.write(.{ .context = &schema, .run = Schema.install });
    }

    pub fn submitJson(service: *const PinsShard, arena: *std.heap.ArenaAllocator, input: []const u8, limits: protocol.Limits) Error!SubmitResult {
        const doc = protocol.Submit.decode(arena.allocator(), input, limits) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return .{ .refused = .{ .reason = .invalid } },
        };
        return service.submit(arena, doc.value);
    }

    pub fn submit(service: *const PinsShard, arena: *std.heap.ArenaAllocator, request: protocol.Submit) Error!SubmitResult {
        if (!std.mem.eql(u8, request.shard, service.id) or !std.mem.eql(u8, request.command.stream, service.id))
            return .{ .refused = .{ .reason = .wrong_shard } };
        if (!ownsOrigin(service.person_id, request.command.key[0])) return .{ .refused = .{ .reason = .wrong_origin } };
        const payload = readPin(arena.allocator(), request.command.payload) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return .{ .refused = .{ .reason = .invalid } },
        };
        if (!std.mem.eql(u8, payload.SetPin.personId, service.person_id)) return .{ .refused = .{ .reason = .wrong_person } };
        if (payload.SetPin.atMs > (try service.now()) +| service.max_clock_skew_ms)
            return .{ .refused = .{ .reason = .future_clock } };
        var admitted = request;
        admitted.command.payload = try toJson(arena.allocator(), payload);
        return .{ .response = try (try service.journal()).submit(arena, admitted) };
    }

    pub fn head(service: *const PinsShard, arena: *std.heap.ArenaAllocator) Error!protocol.Position {
        return (try service.journal()).head(arena);
    }

    pub fn pull(service: *const PinsShard, arena: *std.heap.ArenaAllocator, request: protocol.Pull) Error!protocol.PullResult {
        return (try service.journal()).pull(arena, request);
    }

    pub fn snapshot(service: *const PinsShard, arena: *std.heap.ArenaAllocator, requested: []const u8) Error!protocol.Snapshot {
        return (try service.journal()).snapshot(arena, requested);
    }

    /// Fences older writers and reads while retaining receipt history.
    pub fn advanceEpoch(service: *const PinsShard) Error!protocol.Position {
        return (try service.journal()).advanceEpoch();
    }

    /// Rebuilds from the retained snapshot and the committed tail in one SQL transaction.
    pub fn state(service: *const PinsShard, allocator: Allocator) Error!State {
        try service.binding();
        const Read = struct {
            service: *const PinsShard,
            allocator: Allocator,
            value: ?State = null,
            fn run(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
                const read: *@This() = @ptrCast(@alignCast(context.?));
                if (read.value) |*old| old.deinit();
                read.value = null;
                var scratch: std.heap.ArenaAllocator = .init(tx.writer.allocator);
                defer scratch.deinit();
                const view: authority.View = .{ .tx = tx, .arena = scratch.allocator(), .shard = read.service.id };
                read.value = try read.service.project(view, try view.head(), read.allocator);
            }
        };
        var read: Read = .{ .service = service, .allocator = allocator };
        errdefer if (read.value) |*value| value.deinit();
        try service.writer.write(.{ .context = &read, .run = Read.run });
        return read.value orelse error.Schema;
    }

    pub fn compact(service: *const PinsShard, allocator: Allocator) Error!protocol.Position {
        var projection = try service.state(allocator);
        defer projection.deinit();
        var scratch: std.heap.ArenaAllocator = .init(allocator);
        defer scratch.deinit();
        const snapshot_state = try toJson(scratch.allocator(), .{ .pins = projection.pins });
        return (try service.journal()).compact(projection.head, snapshot_state);
    }

    pub fn backfillChecked(service: *const PinsShard) Error!bool {
        try service.binding();
        const Read = struct {
            found: bool = false,
            fn read(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
                const row: *@This() = @ptrCast(@alignCast(context.?));
                if (fields.len != 1 or fields[0].value != .integer) return error.Schema;
                row.found = true;
            }
        };
        var marker: Read = .{};
        try service.writer.query("SELECT checked_at FROM native_pins_backfill WHERE shard = ?1", &.{.{ .text = service.id }}, .{ .context = &marker, .row = Read.read });
        return marker.found;
    }

    pub fn markBackfilled(service: *const PinsShard) Error!void {
        try service.binding();
        const Mark = struct {
            shard: []const u8,
            time: u64,
            fn run(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
                const marker: *@This() = @ptrCast(@alignCast(context.?));
                _ = try tx.execute("INSERT OR IGNORE INTO native_pins_backfill (shard, checked_at) VALUES (?1, ?2)", &.{
                    .{ .text = marker.shard }, .{ .integer = @intCast(marker.time) },
                }, null);
            }
        };
        var marker: Mark = .{ .shard = service.id, .time = try service.now() };
        try service.writer.write(.{ .context = &marker, .run = Mark.run });
    }

    /// Internal historical ingestion. Each admitted row has its own durable
    /// receipt. A rejected row leaves earlier rows committed for safe retries.
    pub fn backfillBatch(service: *const PinsShard, allocator: Allocator, rows: []const BackfillCommand, done: bool) Error!BackfillResult {
        var result: BackfillResult = .{ .applied = 0, .kept = 0, .checked = false };
        for (rows, 0..) |row, index| {
            var arena: std.heap.ArenaAllocator = .init(allocator);
            defer arena.deinit();
            const scratch = arena.allocator();
            const payload = readPin(scratch, row.payload) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    result.rejected = .{ .index = index, .code = .invalid };
                    break;
                },
            };
            if (!std.mem.eql(u8, payload.SetPin.personId, service.person_id)) {
                result.rejected = .{ .index = index, .code = .wrong_person };
                break;
            }
            const origin = try std.fmt.allocPrint(scratch, "person:{s}/backfill", .{service.person_id});
            const key = try std.fmt.allocPrint(scratch, "{s}@{d}", .{ row.id, payload.SetPin.atMs });
            const position = try service.head(&arena);
            const response = try (try service.journal()).submit(&arena, .{
                .shard = service.id,
                .epoch = position.epoch,
                .command = .{
                    .key = .{ origin, key },
                    .stream = service.id,
                    .payload = try toJson(scratch, payload),
                },
            });
            switch (response) {
                .Accepted, .Duplicate => result.applied += 1,
                else => result.kept += 1,
            }
        }
        if (done and result.rejected == null) try service.markBackfilled();
        result.checked = try service.backfillChecked();
        return result;
    }

    fn now(service: *const PinsShard) ClockError!u64 {
        const time = try service.clock.now_ms(service.clock.context, service.writer.io);
        return if (time <= protocol.max_safe_integer) time else error.ClockUnavailable;
    }

    fn binding(service: *const PinsShard) error{InvalidPayload}!void {
        if (service.person_id.len == 0 or try protocol.streamKind(service.id) != .person or
            !std.mem.eql(u8, service.id["person:".len..], service.person_id)) return error.InvalidPayload;
    }

    fn journal(service: *const PinsShard) error{InvalidPayload}!authority.Shard {
        try service.binding();
        return .{ .id = service.id, .writer = service.writer, .digest = service.digest, .decider = .{ .context = service, .decide = decide } };
    }

    fn decide(context: ?*const anyopaque, view: authority.View, current: authority.Head, command: protocol.Command) db.DatabaseError!authority.Decision {
        const service: *const PinsShard = @ptrCast(@alignCast(context.?));
        const decoded = readPin(view.arena, command.payload) catch |err| return asDatabase(err);
        var projection = try service.project(view, current, view.tx.writer.allocator);
        defer projection.deinit();
        return switch (projection.pins.decide(decoded, service.person_id)) {
            .Refused => |reason| .{ .refused = @tagName(reason) },
            .Accepted => |maybe| planned: {
                const event = maybe orelse break :planned .{ .accepted = &.{} };
                const events = try view.arena.alloc(protocol.Json, 1);
                events[0] = try toJson(view.arena, event);
                break :planned .{ .accepted = events };
            },
        };
    }

    fn project(service: *const PinsShard, view: authority.View, current: authority.Head, allocator: Allocator) db.DatabaseError!State {
        var projection = if (current.snapshot == .null) pins.Pins.init(allocator) else snapshot: {
            const record = json.object(current.snapshot) catch return error.Schema;
            const value = json.require(record, "pins") catch return error.Schema;
            const bytes = try std.json.Stringify.valueAlloc(view.arena, value, .{});
            break :snapshot pins.Pins.decode(allocator, bytes, .{ .max_frame = bytes.len, .max_tokens = bytes.len }) catch |err| return asDatabase(err);
        };
        errdefer projection.deinit();
        for (0..projection.count()) |index| {
            const entry = projection.at(index) orelse return error.Schema;
            if (!std.mem.eql(u8, entry.personId, service.person_id)) return error.Schema;
        }
        var after = current.floor;
        while (after < current.head) {
            var arena: std.heap.ArenaAllocator = .init(view.tx.writer.allocator);
            defer arena.deinit();
            var page_view = view;
            page_view.arena = arena.allocator();
            const limit = @min(256, current.head - after);
            const page = try page_view.entries(after, limit);
            if (page.len != limit) return error.Schema;
            for (page) |entry| {
                for (entry.events) |value| {
                    const bytes = try std.json.Stringify.valueAlloc(page_view.arena, value, .{});
                    const event = pins.Event.decode(page_view.arena, bytes, .{ .max_frame = bytes.len, .max_tokens = bytes.len }) catch |err| return asDatabase(err);
                    defer event.deinit();
                    if (!std.mem.eql(u8, event.value.PinSet.personId, service.person_id)) return error.Schema;
                    projection.evolve(entry.seq, event.value) catch |err| return asDatabase(err);
                }
            }
            after += limit;
        }
        return .{ .pins = projection, .head = current.head };
    }
};

pub fn ownsOrigin(person: []const u8, origin: []const u8) bool {
    const prefix = "person:";
    if (!std.mem.startsWith(u8, origin, prefix)) return false;
    const tail = origin[prefix.len..];
    if (!std.mem.startsWith(u8, tail, person)) return false;
    const device = tail[person.len..];
    return device.len == 0 or (device.len > 1 and device[0] == '/');
}

fn readPin(arena: Allocator, payload: protocol.Json) protocol.DecodeError!pins.Command {
    const bytes = canonical.serialize(arena, payload) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidPayload,
    };
    const command = try pins.Command.decode(arena, bytes, .{ .max_frame = bytes.len, .max_tokens = bytes.len });
    return command.value;
}

fn toJson(arena: Allocator, value: anytype) db.DatabaseError!protocol.Json {
    const bytes = try std.json.Stringify.valueAlloc(arena, value, .{});
    return std.json.parseFromSliceLeaky(protocol.Json, arena, bytes, .{}) catch |err| return asDatabase(err);
}

fn asDatabase(err: anyerror) db.DatabaseError {
    return if (err == error.OutOfMemory) error.OutOfMemory else error.Schema;
}
