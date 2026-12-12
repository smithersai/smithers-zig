//! Ownerless journal records for host-owned direct children.
const std = @import("std");
const journal = @import("../journal.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Child = std.process.Child;
const source_id = "@smthrs/kernel/ProcessLedger";
const run_prefix = "flows.host:";
pub const spawned_event_type = "flows.host.process-spawned.v1";
pub const exited_event_type = "flows.host.process-exited.v1";
pub const reaped_event_type = "flows.host.process-reaped.v1";
pub const skipped_event_type = "flows.host.process-reap-skipped.v1";
const page_size = 256;
const max_replay_entries = 16 * 1024;
const max_payload_bytes = 8192;
const max_text_bytes = 256;
const max_command_bytes = 4096;
const max_timestamp = std.math.maxInt(i54);

pub const Error = journal.JournalError || error{ InvalidProcessRecord, ProcessIdentityUnavailable };
pub const ReplayError = error{ InvalidProcessRecord, JournalUnreadable, CursorStalled, ReplayLimit, Canceled, OutOfMemory };
pub const Birth = [16]u8;

pub const Options = struct {
    host_id: []const u8,
    owner_pid: u31,
    incarnation: []const u8,
};

pub const Record = struct {
    pid: u31,
    pgid: ?u31 = null,
    host_id: []const u8,
    owner_pid: u31,
    started_at_ms: i64,
    command_digest: []const u8,
    incarnation: ?[]const u8,
    /// Opaque proof supplied by the owner. A provider must distinguish reuse
    /// of the PID and a different system boot.
    birth: ?Birth = null,
};

pub const Refusal = enum {
    @"owner-alive",
    @"own-group",
    @"no-group",
    @"process-gone",
    @"identity-mismatch",
    @"identity-unverified",
    @"kill-failed",
};

pub const Transition = union(enum) {
    spawned,
    exited,
    reaped,
    skipped: Refusal,

    fn eventType(transition: Transition) []const u8 {
        return switch (transition) {
            .spawned => spawned_event_type,
            .exited => exited_event_type,
            .reaped => reaped_event_type,
            .skipped => skipped_event_type,
        };
    }
};

const event_types: []const []const u8 = &.{
    spawned_event_type,
    exited_event_type,
    reaped_event_type,
    skipped_event_type,
};

pub const Clock = struct {
    context: ?*anyopaque = null,
    now: *const fn (?*anyopaque, Io) i64 = wallTime,

    fn wallTime(_: ?*anyopaque, io: Io) i64 {
        return Io.Clock.real.now(io).toMilliseconds();
    }
};

pub const Claim = struct {
    context: ?*anyopaque,
    /// The child belongs to this scope and its PID has not been reaped.
    birth: *const fn (?*anyopaque, Allocator, Io, *const Child) Error!Birth,
};

pub const Tracker = struct {
    ledger: Ledger,
    claim: Claim,
    clock: Clock = .{},
    /// Observation records an already launched child. Prepared tracking
    /// requires a platform port that can keep it gated until commit.
    start: enum { prepared, observe_started } = .prepared,

    pub fn startedAt(tracker: Tracker, io: Io) i64 {
        return tracker.clock.now(tracker.clock.context, io);
    }

    /// Borrows the ledger options and the executable for the child's scope.
    pub fn acquire(tracker: Tracker, allocator: Allocator, io: Io, child: *const Child, executable: []const u8, started: i64) Error!Record {
        const pid = std.math.cast(u31, child.id orelse return error.ProcessIdentityUnavailable) orelse
            return error.ProcessIdentityUnavailable;
        var record: Record = .{
            .pid = pid,
            .host_id = tracker.ledger.options.host_id,
            .owner_pid = tracker.ledger.options.owner_pid,
            .started_at_ms = started,
            .command_digest = executable,
            .incarnation = tracker.ledger.options.incarnation,
        };
        try validate(record);
        record.birth = try tracker.claim.birth(tracker.claim.context, allocator, io, child);
        try tracker.ledger.append(allocator, io, record, .spawned);
        return record;
    }
};

pub const Records = struct {
    arena: std.heap.ArenaAllocator,
    items: []const Record,
    malformed: usize,

    pub fn deinit(records: *Records) void {
        records.arena.deinit();
        records.* = undefined;
    }
};

pub const Ledger = struct {
    options: Options,
    journal: journal.Journal,

    pub fn append(ledger: Ledger, allocator: Allocator, io: Io, record: Record, transition: Transition) Error!void {
        try validate(record);
        if (!std.mem.eql(u8, record.host_id, ledger.options.host_id)) return error.InvalidProcessRecord;
        if ((transition == .spawned or transition == .exited) and !ledger.isCurrent(record)) return error.InvalidProcessRecord;
        if ((transition == .reaped or transition == .skipped) and ledger.isCurrent(record)) return error.InvalidProcessRecord;
        var scratch = std.heap.ArenaAllocator.init(allocator);
        defer scratch.deinit();
        const arena = scratch.allocator();
        var payload: std.json.ObjectMap = .empty;
        try payload.put(arena, "pid", .{ .integer = record.pid });
        try payload.put(arena, "pgid", if (record.pgid) |pgid| .{ .integer = pgid } else .null);
        try payload.put(arena, "hostId", .{ .string = record.host_id });
        try payload.put(arena, "ownerPid", .{ .integer = record.owner_pid });
        try payload.put(arena, "startedAtMs", .{ .integer = record.started_at_ms });
        try payload.put(arena, "commandDigest", .{ .string = record.command_digest });
        if (record.incarnation) |nonce| try payload.put(arena, "incarnation", .{ .string = nonce });
        const hex = if (record.birth) |birth| std.fmt.bytesToHex(birth, .lower) else undefined;
        if (record.birth != null) try payload.put(arena, "directChildBirth", .{ .string = &hex });
        if (transition == .skipped) try payload.put(arena, "reason", .{ .string = @tagName(transition.skipped) });
        var log = ledger.journal;
        log.io = io;
        const receipt = try log.emitDurableUnfenced(arena, .{
            .run_id = try hostRunId(arena, ledger.options.host_id),
            .source_id = source_id,
            .event_type = transition.eventType(),
            .payload = .{ .object = payload },
        });
        if (receipt == .duplicate and receipt.duplicate.status != .committed) return error.SinkFailed;
    }

    /// Reads a complete bounded interval before admitting any inherited record.
    /// Upstream snapshots are an optimization; durable transitions remain the
    /// authority for direct-child identity.
    pub fn orphans(ledger: Ledger, allocator: Allocator, io: Io) ReplayError!Records {
        var result: Records = .{ .arena = .init(allocator), .items = &.{}, .malformed = 0 };
        errdefer result.deinit();
        const owned = result.arena.allocator();
        const run_id = try hostRunId(owned, ledger.options.host_id);
        var log = ledger.journal;
        log.io = io;
        const head = log.head(run_id) catch |err| return replayError(err);
        if (head.after_seq != null) return error.JournalUnreadable;
        const through = head.max_seq orelse return result;
        var live: std.StringArrayHashMapUnmanaged(Record) = .empty;
        var retired: std.StringHashMapUnmanaged(void) = .empty;
        var after: ?journal.Seq = null;
        var rows: usize = 0;
        replay: while (true) {
            try io.checkCancel();
            var page = log.entries(allocator, .{
                .run_id = run_id,
                .after = after,
                .event_types = event_types,
                .limit = page_size,
            }) catch |err| return replayError(err);
            defer page.deinit();
            if (page.entries.len > page_size) return error.JournalUnreadable;
            if (page.has_more and page.entries.len == 0) return error.CursorStalled;
            var scratch = std.heap.ArenaAllocator.init(allocator);
            defer scratch.deinit();
            const temporary = scratch.allocator();
            for (page.entries) |entry| {
                if (after) |prior| if (entry.seq <= prior) return error.CursorStalled;
                if (entry.seq > through) break :replay;
                after = entry.seq;
                if (!std.mem.eql(u8, entry.run_id, run_id)) return error.JournalUnreadable;
                rows += 1;
                if (rows > max_replay_entries) return error.ReplayLimit;
                if (!std.mem.eql(u8, entry.source_id, source_id)) continue;
                const spawned = std.mem.eql(u8, entry.event_type, spawned_event_type);
                if (!spawned and !std.mem.eql(u8, entry.event_type, exited_event_type) and
                    !std.mem.eql(u8, entry.event_type, reaped_event_type) and
                    !std.mem.eql(u8, entry.event_type, skipped_event_type)) continue;
                const record = (try decode(temporary, entry.payload_json)) orelse {
                    result.malformed += 1;
                    continue;
                };
                if (!std.mem.eql(u8, record.host_id, ledger.options.host_id)) {
                    result.malformed += 1;
                    continue;
                }
                if (ledger.isCurrent(record)) continue;
                const key = try recordKey(temporary, record);
                if (spawned) {
                    if (live.contains(key) or retired.contains(key)) continue;
                    var copy = record;
                    copy.host_id = run_id[run_prefix.len..];
                    copy.command_digest = try owned.dupe(u8, record.command_digest);
                    if (record.incarnation) |nonce| copy.incarnation = try owned.dupe(u8, nonce);
                    try live.put(owned, try owned.dupe(u8, key), copy);
                } else {
                    _ = live.orderedRemove(key);
                    if (!retired.contains(key)) try retired.put(owned, try owned.dupe(u8, key), {});
                }
            }
            if (!page.has_more or after == through) break;
        }
        result.items = live.values();
        return result;
    }

    fn isCurrent(ledger: Ledger, record: Record) bool {
        return record.owner_pid == ledger.options.owner_pid and
            std.mem.eql(u8, record.incarnation orelse return false, ledger.options.incarnation);
    }
};

pub fn hostRunId(allocator: Allocator, host_id: []const u8) (Allocator.Error || error{InvalidProcessRecord})![]u8 {
    if (!validText(host_id, max_text_bytes)) return error.InvalidProcessRecord;
    return std.mem.concat(allocator, u8, &.{ run_prefix, host_id });
}

fn recordKey(allocator: Allocator, record: Record) Allocator.Error![]const u8 {
    const hex = std.fmt.bytesToHex(record.birth orelse @as(Birth, @splat(0)), .lower);
    return std.fmt.allocPrint(allocator, "{d}:{d}:{d}:{s}:{s}", .{
        record.pid, record.started_at_ms, record.owner_pid, if (record.birth == null) "" else &hex, record.incarnation orelse "",
    });
}

fn decode(allocator: Allocator, input: []const u8) Allocator.Error!?Record {
    if (input.len > max_payload_bytes) return null;
    const object = std.json.parseFromSliceLeaky(std.json.Value, allocator, input, .{ .max_value_len = max_payload_bytes }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return null,
    };
    if (object != .object) return null;
    const members = object.object;
    const group = members.get("pgid") orelse return null;
    const pid = std.math.cast(u31, integer(members.get("pid")) orelse return null) orelse return null;
    const owner = std.math.cast(u31, integer(members.get("ownerPid")) orelse return null) orelse return null;
    const pgid = if (group == .null) null else std.math.cast(u31, integer(group) orelse return null) orelse return null;
    const nonce = if (members.get("incarnation")) |value| string(value) orelse return null else null;
    var birth: ?Birth = null;
    if (members.get("directChildBirth")) |value| {
        const hex = string(value) orelse return null;
        var bytes: Birth = undefined;
        if (hex.len != bytes.len * 2) return null;
        _ = std.fmt.hexToBytes(&bytes, hex) catch return null;
        birth = bytes;
    }
    const record: Record = .{
        .pid = pid,
        .pgid = pgid,
        .host_id = string(members.get("hostId")) orelse return null,
        .owner_pid = owner,
        .started_at_ms = integer(members.get("startedAtMs")) orelse return null,
        .command_digest = string(members.get("commandDigest")) orelse return null,
        .incarnation = nonce,
        .birth = birth,
    };
    validate(record) catch return null;
    return record;
}

fn validate(record: Record) error{InvalidProcessRecord}!void {
    if (record.pid == 0 or record.owner_pid == 0 or record.pid == record.owner_pid or record.pgid == 0 or
        record.started_at_ms < 0 or record.started_at_ms > max_timestamp or
        !validText(record.host_id, max_text_bytes) or !validText(record.command_digest, max_command_bytes)) return error.InvalidProcessRecord;
    if (record.incarnation) |nonce| if (!validText(nonce, max_text_bytes)) return error.InvalidProcessRecord;
    if (record.birth) |birth| {
        if (record.pgid != null or record.incarnation == null or std.mem.allEqual(u8, &birth, 0)) return error.InvalidProcessRecord;
    }
}

fn integer(value: ?std.json.Value) ?i64 {
    const item = value orelse return null;
    return if (item == .integer) item.integer else null;
}

fn string(value: ?std.json.Value) ?[]const u8 {
    const item = value orelse return null;
    return if (item == .string) item.string else null;
}

fn validText(value: []const u8, max: usize) bool {
    return value.len > 0 and value.len <= max and std.unicode.utf8ValidateSlice(value) and std.mem.findScalar(u8, value, 0) == null;
}

fn replayError(err: journal.JournalError) ReplayError {
    return switch (err) {
        error.Canceled => error.Canceled,
        error.OutOfMemory => error.OutOfMemory,
        else => error.JournalUnreadable,
    };
}
