//! Issue-bound mutation receipts and read-only evidence for reconciliation.
const std = @import("std");
const batch = @import("mutation_batch.zig");
const crypto = @import("../crypto.zig");
const json = @import("../rpc/json.zig");
const metadata = @import("metadata.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Base = batch.Base;
const max_receipt_bytes = 8 * 1024 * 1024;
const max_path_bytes = 4096;

pub const Error = Allocator.Error || error{ InvalidIntent, InvalidReceipt, IntentMismatch };

pub const Scope = struct {
    root: metadata.Identity,
    /// Derived by the caller from the authenticated owner. Never a bearer token.
    audience: [16]u8,
    operation: [16]u8,
};

pub const Expected = struct {
    path: []const u8,
    before: Base,
    after: Base,
};

pub const Intent = struct {
    scope: Scope,
    changes: []const Expected,

    fn fingerprint(intent: Intent, allocator: Allocator) Error![64]u8 {
        if (intent.scope.root.inode == 0 or std.mem.allEqual(u8, &intent.scope.audience, 0) or
            std.mem.allEqual(u8, &intent.scope.operation, 0) or intent.changes.len == 0 or
            intent.changes.len > batch.max_files) return error.InvalidIntent;
        var seen: std.StringHashMapUnmanaged(void) = .empty;
        defer seen.deinit(allocator);
        var hash: crypto.Sha256State = .{};
        try add(&hash, "smithers.native.file-mutation.checkpoint.v1\x00");
        try add(&hash, &intent.scope.audience);
        try add(&hash, &intent.scope.operation);
        var identity: [18]u8 = undefined;
        std.mem.writeInt(u64, identity[0..8], intent.scope.root.device, .big);
        std.mem.writeInt(u64, identity[8..16], intent.scope.root.inode, .big);
        std.mem.writeInt(u16, identity[16..18], @intCast(intent.changes.len), .big);
        try add(&hash, &identity);
        for (intent.changes) |change| {
            if (!validPath(change.path) or (try seen.getOrPut(allocator, change.path)).found_existing) return error.InvalidIntent;
            var size: [2]u8 = undefined;
            std.mem.writeInt(u16, &size, @intCast(change.path.len), .big);
            try add(&hash, &size);
            try add(&hash, change.path);
            try addBase(&hash, change.before);
            try addBase(&hash, change.after);
        }
        return hash.finish();
    }
};

pub const Write = struct { path: []const u8, post: Base, raced: ?[64]u8 = null };
pub const State = enum { complete, stale_preflight, moved_off_preflight, refused_preflight, stopped, uncertain, unknown };
pub const Failure = struct {
    index: u16,
    /// Native providers can report a failure without a daemon error number.
    daemon_code: ?u8 = null,
    current: ?Base = null,
};

pub const Checkpoint = struct {
    arena: std.heap.ArenaAllocator,
    intent_digest: [64]u8,
    writes: []const Write = &.{},
    state: State = .unknown,
    failure: ?Failure = null,
    cleanup_failed: bool = false,

    pub fn deinit(checkpoint: *Checkpoint) void {
        checkpoint.arena.deinit();
        checkpoint.* = undefined;
    }

    /// Use when delivery or provider settlement was interrupted or unverified.
    pub fn unknown(allocator: Allocator, intent: Intent) Error!Checkpoint {
        return .{ .arena = .init(allocator), .intent_digest = try intent.fingerprint(allocator) };
    }

    /// The local daemon's JSON receipt. Validate every known postimage and
    /// the exit status before accepting any durable-prefix evidence.
    pub fn fromDaemon(allocator: Allocator, intent: Intent, exit: u8, raw: []const u8) Error!Checkpoint {
        var checkpoint = try unknown(allocator, intent);
        errdefer checkpoint.deinit();
        var parsing: std.heap.ArenaAllocator = .init(allocator);
        defer parsing.deinit();
        const reply = try parse(std.json.Value, parsing.allocator(), raw);
        if (reply != .object) return error.InvalidReceipt;
        const raw_writes = reply.object.get("writes") orelse return error.InvalidReceipt;
        if (raw_writes != .array or raw_writes.array.items.len > intent.changes.len) return error.InvalidReceipt;
        const owned = checkpoint.arena.allocator();
        const writes = try owned.alloc(Write, raw_writes.array.items.len);
        for (raw_writes.array.items, writes, intent.changes[0..writes.len]) |record, *write, expected| {
            if (record != .object) return error.InvalidReceipt;
            const path = try wireString(record.object.get("path"));
            const post_digest = try wireString(record.object.get("post_digest"));
            const raced = if (record.object.get("raced")) |race| try wireString(race) else null;
            write.* = try admitWrite(owned, expected, .{ .path = path, .post_digest = post_digest, .raced = raced });
        }
        checkpoint.writes = writes;
        const failure = reply.object.get("failure") orelse {
            if (exit != 0) return error.InvalidReceipt;
            checkpoint.state = .complete;
            try checkpoint.validate(intent);
            return checkpoint;
        };
        if (exit == 0 or failure != .object) return error.InvalidReceipt;
        const index = try wireIndex(failure.object.get("index"));
        const code = try wireIndex(failure.object.get("code"));
        const preflight = failure.object.get("preflight") orelse return error.InvalidReceipt;
        if (code == 0 or code > 12 or index >= intent.changes.len or preflight != .bool)
            return error.InvalidReceipt;
        checkpoint.state = if (!preflight.bool) .uncertain else switch (code) {
            4 => .stale_preflight,
            10 => .moved_off_preflight,
            else => .refused_preflight,
        };
        const current = if (checkpoint.state == .stale_preflight) digest: {
            const value = if (failure.object.get("current_digest")) |raw_digest| try wireString(raw_digest) else "absent";
            break :digest Base.parse(value) catch return error.InvalidReceipt;
        } else null;
        checkpoint.failure = .{ .index = index, .daemon_code = @intCast(code), .current = current };
        try checkpoint.validate(intent);
        return checkpoint;
    }

    pub fn fromNative(allocator: Allocator, intent: Intent, receipt: batch.Receipt) Error!Checkpoint {
        var checkpoint = try unknown(allocator, intent);
        errdefer checkpoint.deinit();
        const scratch = checkpoint.arena.allocator();
        if (receipt.writes.len > intent.changes.len) return error.InvalidReceipt;
        const writes = try scratch.alloc(Write, receipt.writes.len);
        for (receipt.writes, writes, intent.changes[0..writes.len]) |item, *write, expected| {
            if (!std.mem.eql(u8, expected.path, item.path) or !expected.after.matches(item.post_digest))
                return error.InvalidReceipt;
            write.* = .{ .path = try scratch.dupe(u8, item.path), .post = item.post_digest };
        }
        checkpoint.writes = writes;
        checkpoint.cleanup_failed = receipt.cleanup_error != null;
        if (receipt.stopped) |failed| {
            if (failed.index >= intent.changes.len or !std.mem.eql(u8, failed.path, intent.changes[failed.index].path))
                return error.InvalidReceipt;
            var failure: Failure = .{ .index = @intCast(failed.index) };
            checkpoint.state = switch (failed.phase) {
                .preflight => switch (failed.reason) {
                    .stale => |stale| state: {
                        if (!stale.base.matches(intent.changes[failed.index].before)) return error.InvalidReceipt;
                        failure.current = stale.current;
                        break :state .stale_preflight;
                    },
                    .failed => .refused_preflight,
                    .uncertain => return error.InvalidReceipt,
                },
                .staging => if (failed.reason == .failed) .refused_preflight else return error.InvalidReceipt,
                .publication => switch (failed.reason) {
                    .uncertain => .uncertain,
                    .failed => .stopped,
                    .stale => return error.InvalidReceipt,
                },
            };
            checkpoint.failure = failure;
        } else {
            checkpoint.state = .complete;
        }
        try checkpoint.validate(intent);
        return checkpoint;
    }

    /// Serializes evidence only. The caller owns persistence and authentication
    /// of these bytes, as with any other trusted host receipt.
    pub fn encode(checkpoint: Checkpoint, allocator: Allocator, intent: Intent) Error![]u8 {
        try checkpoint.verify(allocator, intent);
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        const records = try scratch.alloc(WireWrite, checkpoint.writes.len);
        for (checkpoint.writes, records) |*write, *record| record.* = .{
            .path = write.path,
            .post_digest = text(&write.post),
            .raced = if (write.raced) |*race| race else null,
        };
        const failure: ?WireFailure = if (checkpoint.failure) |*failed|
            .{ .index = failed.index, .daemon_code = failed.daemon_code, .current_digest = if (failed.current) |*current| text(current) else null }
        else
            null;
        return std.json.Stringify.valueAlloc(allocator, Envelope{
            .version = 1,
            .intent_digest = &checkpoint.intent_digest,
            .writes = records,
            .state = checkpoint.state,
            .failure = failure,
            .cleanup_failed = checkpoint.cleanup_failed,
        }, .{});
    }

    /// Reads only the envelope. The expected operation, owner and ordered
    /// intent come from the caller, never from storage.
    pub fn decode(allocator: Allocator, intent: Intent, raw: []const u8) Error!Checkpoint {
        var checkpoint = try unknown(allocator, intent);
        errdefer checkpoint.deinit();
        const scratch = checkpoint.arena.allocator();
        const record = try parse(Envelope, scratch, raw);
        if (record.version != 1) return error.InvalidReceipt;
        if (!std.mem.eql(u8, record.intent_digest, &checkpoint.intent_digest)) return error.IntentMismatch;
        checkpoint.writes = try readWrites(scratch, intent, record.writes);
        checkpoint.state = record.state;
        checkpoint.cleanup_failed = record.cleanup_failed;
        if (record.failure) |failure| checkpoint.failure = .{
            .index = failure.index,
            .daemon_code = failure.daemon_code,
            .current = if (failure.current_digest) |current| (Base.parse(current) catch return error.InvalidReceipt) else null,
        };
        try checkpoint.validate(intent);
        return checkpoint;
    }

    /// A completed receipt resolves settlement only. This method never grants
    /// post-resume mutation authority, even for a proved preflight refusal.
    pub fn verify(checkpoint: Checkpoint, allocator: Allocator, intent: Intent) Error!void {
        const expected = try intent.fingerprint(allocator);
        if (!std.crypto.timing_safe.eql([64]u8, checkpoint.intent_digest, expected)) return error.IntentMismatch;
        try checkpoint.validate(intent);
    }

    fn validate(checkpoint: Checkpoint, intent: Intent) Error!void {
        if (checkpoint.writes.len > intent.changes.len) return error.InvalidReceipt;
        for (checkpoint.writes, intent.changes[0..checkpoint.writes.len]) |write, expected| {
            if (!std.mem.eql(u8, expected.path, write.path) or !expected.after.matches(write.post)) return error.InvalidReceipt;
            if (write.raced) |race| _ = crypto.parseDigest(&race) catch return error.InvalidReceipt;
        }
        switch (checkpoint.state) {
            .complete => {
                if (checkpoint.writes.len != intent.changes.len or checkpoint.failure != null or checkpoint.cleanup_failed)
                    return error.InvalidReceipt;
            },
            .unknown => if (checkpoint.writes.len != 0 or checkpoint.failure != null) return error.InvalidReceipt,
            else => {
                const failed = checkpoint.failure orelse return error.InvalidReceipt;
                if (failed.index >= intent.changes.len) return error.InvalidReceipt;
                if (failed.daemon_code) |code| if (code == 0 or code > 12) return error.InvalidReceipt;
                switch (checkpoint.state) {
                    .stale_preflight => {
                        const current = failed.current orelse return error.InvalidReceipt;
                        if (current == .sha256) _ = crypto.parseDigest(&current.sha256) catch return error.InvalidReceipt;
                        if (checkpoint.writes.len != 0 or current.matches(intent.changes[failed.index].before) or
                            (failed.daemon_code != null and failed.daemon_code != 4)) return error.InvalidReceipt;
                    },
                    .moved_off_preflight => {
                        if (checkpoint.writes.len != 0 or failed.current != null or failed.daemon_code != 10)
                            return error.InvalidReceipt;
                    },
                    .refused_preflight => {
                        if (checkpoint.writes.len != 0 or failed.current != null or failed.daemon_code == 4 or failed.daemon_code == 10)
                            return error.InvalidReceipt;
                    },
                    .stopped, .uncertain => {
                        if (checkpoint.writes.len != failed.index or failed.current != null or
                            (checkpoint.state == .stopped and failed.daemon_code != null)) return error.InvalidReceipt;
                    },
                    .complete, .unknown => unreachable,
                }
            },
        }
    }
};

const WireWrite = struct { path: []const u8, post_digest: []const u8, raced: ?[]const u8 = null };
const WireFailure = struct { index: u16, daemon_code: ?u8 = null, current_digest: ?[]const u8 = null };
const Envelope = struct {
    version: u8,
    intent_digest: []const u8,
    writes: []const WireWrite,
    state: State,
    failure: ?WireFailure = null,
    cleanup_failed: bool = false,
};

fn parse(comptime T: type, allocator: Allocator, raw: []const u8) Error!T {
    json.preflight(allocator, raw, .{ .max_frame = max_receipt_bytes, .max_depth = 12, .max_tokens = 8192 }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidReceipt,
    };
    return std.json.parseFromSliceLeaky(T, allocator, raw, .{ .allocate = .alloc_always }) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidReceipt,
    };
}

fn readWrites(allocator: Allocator, intent: Intent, records: []const WireWrite) Error![]const Write {
    if (records.len > intent.changes.len) return error.InvalidReceipt;
    const writes = try allocator.alloc(Write, records.len);
    for (records, writes, intent.changes[0..records.len]) |record, *write, expected|
        write.* = try admitWrite(allocator, expected, record);
    return writes;
}

fn admitWrite(allocator: Allocator, expected: Expected, record: WireWrite) Error!Write {
    if (!std.mem.eql(u8, expected.path, record.path)) return error.InvalidReceipt;
    const after = Base.parse(record.post_digest) catch return error.InvalidReceipt;
    if (!expected.after.matches(after)) return error.InvalidReceipt;
    return .{
        .path = try allocator.dupe(u8, expected.path),
        .post = after,
        .raced = if (record.raced) |race| (crypto.parseDigest(race) catch return error.InvalidReceipt) else null,
    };
}

fn wireString(raw: ?std.json.Value) error{InvalidReceipt}![]const u8 {
    const value = raw orelse return error.InvalidReceipt;
    return if (value == .string) value.string else error.InvalidReceipt;
}

fn wireIndex(raw: ?std.json.Value) error{InvalidReceipt}!u16 {
    const value = raw orelse return error.InvalidReceipt;
    if (value != .integer) return error.InvalidReceipt;
    return std.math.cast(u16, value.integer) orelse error.InvalidReceipt;
}

pub fn validPath(path: []const u8) bool {
    if (path.len == 0 or path.len > max_path_bytes or std.mem.findScalar(u8, path, 0) != null or !std.unicode.utf8ValidateSlice(path))
        return false;
    var components = std.mem.splitScalar(u8, path, '/');
    while (components.next()) |part| {
        if (part.len == 0 or std.mem.eql(u8, part, ".") or std.mem.eql(u8, part, "..") or
            std.ascii.eqlIgnoreCase(part, ".git") or std.ascii.eqlIgnoreCase(part, ".jj")) return false;
    }
    return true;
}

fn add(hash: *crypto.Sha256State, bytes: []const u8) Error!void {
    hash.update(bytes) catch return error.InvalidIntent;
}

fn addBase(hash: *crypto.Sha256State, base: Base) Error!void {
    switch (base) {
        .absent => try add(hash, "\x00"),
        .sha256 => |digest| {
            _ = crypto.parseDigest(&digest) catch return error.InvalidIntent;
            try add(hash, "\x01");
            try add(hash, &digest);
        },
    }
}

fn text(base: *const Base) []const u8 {
    return switch (base.*) {
        .absent => "absent",
        .sha256 => |*digest| digest,
    };
}
