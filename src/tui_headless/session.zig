//! Versioned JSONL turn receipts, terminal-state recovery, and redaction.
const std = @import("std");
const engine = @import("../engine_store.zig");
const journal = @import("../journal.zig");
const model = @import("model.zig");
const Allocator = std.mem.Allocator;
const Error = model.Error;
const Json = model.Json;

pub const not_resumed = "Not resumed: its input held a credential";
pub const corrupt_tag = "SessionCorrupt";
pub const write_failed_tag = "SessionWriteFailed";

pub const Limits = struct {
    max_bytes: usize = 16 * 1024 * 1024,
    max_record_bytes: usize = 4 * 1024 * 1024,
    max_records: usize = 100_000,
    write_attempts: u8 = 8,
};

pub const Header = struct {
    id: []const u8,
    cwd: []const u8,
    created_at: i64,
    parent: ?[]const u8 = null,
};

pub const Diagnostic = struct { line: usize = 0 };

pub const Document = struct {
    arena: std.heap.ArenaAllocator,
    records: []const Json,
    revision: ?u64 = null,
    /// Number of source bytes preserved before the next append.
    prefix: usize,

    pub fn deinit(document: *Document) void {
        document.arena.deinit();
        document.* = undefined;
    }
};

/// A damaged final record is a torn write. Damage before the tail breaks the session.
pub fn parse(allocator: Allocator, bytes: []const u8, limits: Limits, diagnostic: ?*Diagnostic) Error!Document {
    if (diagnostic) |detail| detail.* = .{};
    if (bytes.len > limits.max_bytes) return error.RecordLimit;
    var memory: std.heap.ArenaAllocator = .init(allocator);
    errdefer memory.deinit();
    const arena = memory.allocator();
    const content = std.mem.trimEnd(u8, bytes, " \t\r\n");
    var prefix = if (content.len == 0) 0 else bytes.len;
    var records: std.ArrayList(Json) = .empty;
    var lines = std.mem.splitScalar(u8, bytes, '\n');
    var offset: usize = 0;
    var line: usize = 0;
    while (lines.next()) |wire| {
        const start = offset;
        offset += wire.len;
        if (offset < bytes.len) offset += 1;
        line += 1;
        const text = std.mem.trim(u8, wire, " \t\r");
        if (text.len == 0) continue;
        if (text.len > limits.max_record_bytes or records.items.len >= limits.max_records) return error.RecordLimit;
        const value = parseRecord(arena, text) catch |err| {
            if (err != error.SessionCorrupt) return err;
            if (offset >= content.len) {
                prefix = start;
                break;
            }
            if (diagnostic) |detail| detail.line = line;
            return error.SessionCorrupt;
        };
        try records.append(arena, value);
    }
    return .{ .arena = memory, .records = records.items, .prefix = prefix };
}

fn parseRecord(arena: Allocator, text: []const u8) Error!Json {
    const value = std.json.parseFromSliceLeaky(Json, arena, text, .{ .allocate = .alloc_always }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.SessionCorrupt,
    };
    if (model.tag(value, "type") == null) return error.SessionCorrupt;
    return value;
}

pub const Position = union(enum) { current, create, revision: u64 };

/// Uses the injected store's atomic compare-and-swap. Its snapshot payload is
/// ordinary Smithers JSONL. Publication failures with uncertain durability
/// propagate so the caller can reload before retrying.
pub const Session = struct {
    store: engine.Store,
    redactor: journal.Redactor,
    limits: Limits = .{},

    pub fn load(session: Session, allocator: Allocator, io: std.Io, id: []const u8, diagnostic: ?*Diagnostic) Error!?Document {
        const key = try storeKey(allocator, id);
        defer allocator.free(key);
        var snapshot = (session.store.load(allocator, io, key) catch |err| return fromStore(err)) orelse return null;
        defer snapshot.deinit(allocator);
        var document = try parse(allocator, snapshot.bytes, session.limits, diagnostic);
        errdefer document.deinit();
        try checkHeader(document.records, id);
        document.revision = snapshot.revision;
        return document;
    }

    pub fn append(
        session: Session,
        allocator: Allocator,
        io: std.Io,
        id: []const u8,
        position: Position,
        initial: ?Header,
        records: []const Json,
    ) Error!u64 {
        if (records.len == 0) return error.InvalidEvent;
        if (records.len > session.limits.max_records) return error.RecordLimit;
        const key = try storeKey(allocator, id);
        defer allocator.free(key);
        var memory: std.heap.ArenaAllocator = .init(allocator);
        defer memory.deinit();
        const arena = memory.allocator();
        const rows = try arena.alloc([]const u8, records.len);
        var added: usize = 0;
        for (records, rows) |record, *destination| {
            const kind = model.tag(record, "type") orelse return error.InvalidEvent;
            if (std.mem.eql(u8, kind, "session")) return error.InvalidEvent;
            destination.* = try session.line(arena, record, kind);
            added +|= destination.len;
            if (added > session.limits.max_bytes) return error.RecordLimit;
        }
        const attempts = @max(@as(u8, 1), session.limits.write_attempts);
        for (0..attempts) |_| {
            try io.checkCancel();
            var outer = session.store.load(allocator, io, key) catch |err| return fromStore(err);
            defer if (outer) |*snapshot| snapshot.deinit(allocator);
            const revision = if (outer) |snapshot| snapshot.revision else null;
            switch (position) {
                .current => {},
                .create => if (revision != null) return error.SessionConflict,
                .revision => |expected| if (revision != expected) return error.SessionConflict,
            }

            var output: std.Io.Writer.Allocating = .init(allocator);
            defer output.deinit();
            if (outer) |snapshot| {
                var previous = try parse(allocator, snapshot.bytes, session.limits, null);
                defer previous.deinit();
                try checkHeader(previous.records, id);
                if (records.len > session.limits.max_records - previous.records.len or
                    previous.prefix +| added > session.limits.max_bytes) return error.RecordLimit;
                const retained = snapshot.bytes[0..previous.prefix];
                output.writer.writeAll(retained) catch return error.OutOfMemory;
                if (retained.len > 0 and retained[retained.len - 1] != '\n') {
                    output.writer.writeByte('\n') catch return error.OutOfMemory;
                }
            } else {
                if (records.len == session.limits.max_records) return error.RecordLimit;
                const header = initial orelse return error.SessionMissing;
                if (!std.mem.eql(u8, header.id, id) or !model.validIdentifier(header.cwd)) return error.InvalidEvent;
                const bytes = try std.json.Stringify.valueAlloc(allocator, .{
                    .type = "session",
                    .version = @as(u8, 1),
                    .id = header.id,
                    .cwd = header.cwd,
                    .createdAt = header.created_at,
                    .parent = header.parent,
                }, .{ .emit_null_optional_fields = false });
                defer allocator.free(bytes);
                if (bytes.len > session.limits.max_record_bytes or bytes.len +| 1 +| added > session.limits.max_bytes)
                    return error.RecordLimit;
                output.writer.writeAll(bytes) catch return error.OutOfMemory;
                output.writer.writeByte('\n') catch return error.OutOfMemory;
            }
            for (rows) |row| output.writer.writeAll(row) catch return error.OutOfMemory;
            if (output.written().len > session.limits.max_bytes) return error.RecordLimit;
            return session.store.commit(allocator, io, key, revision, output.written()) catch |err| {
                if (err == error.RevisionConflict and position == .current) continue;
                return fromStore(err);
            };
        }
        return error.SessionConflict;
    }

    fn line(session: Session, arena: Allocator, record: Json, kind: []const u8) Error![]const u8 {
        const clean = if (std.mem.eql(u8, kind, "tab"))
            try session.cleanTab(arena, record)
        else blk: {
            var stable = record;
            if (std.mem.eql(u8, kind, "event")) {
                const event = model.get(record, "event") orelse return error.InvalidEvent;
                if (std.mem.eql(u8, model.tag(event, "_tag") orelse return error.InvalidEvent, "model-requested")) {
                    stable = try copyObject(arena, record);
                    var summary = try copyObject(arena, event);
                    _ = summary.object.orderedRemove("request");
                    try stable.object.put(arena, "event", summary);
                }
            }
            break :blk try session.redact(arena, stable);
        };
        const bytes = try std.json.Stringify.valueAlloc(arena, clean, .{});
        if (bytes.len > session.limits.max_record_bytes) return error.RecordLimit;
        return std.mem.concat(arena, u8, &.{ bytes, "\n" });
    }

    fn cleanTab(session: Session, arena: Allocator, record: Json) Error!Json {
        var envelope = try copyObject(arena, try session.redact(arena, record));
        const tab = model.get(record, "tab") orelse return error.InvalidWorker;
        var copy = try copyObject(arena, model.get(envelope, "tab") orelse return error.InvalidWorker);
        // File references and declared worker identities are locators.
        for ([_][]const u8{ "id", "file", "parent", "seat", "activeSeat", "continuationId" }) |key| {
            if (model.get(tab, key)) |loc| {
                if (loc != .string) return error.InvalidWorker;
                try copy.object.put(arena, key, loc);
            }
        }
        var changed = false;
        for ([_][]const u8{ "prompt", "history", "answered", "harness" }) |field| {
            const before = model.get(tab, field) orelse continue;
            const after = model.get(copy, field) orelse .null;
            changed = changed or !(try equivalent(arena, before, after));
        }
        try envelope.object.put(arena, "tab", copy);
        if (changed) try envelope.object.put(arena, "redacted", .{ .bool = true });
        return envelope;
    }

    fn redact(session: Session, arena: Allocator, value: Json) Error!Json {
        return session.redactor.apply(arena, value, session.limits.max_record_bytes) catch |err| switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.Canceled => error.Canceled,
            else => error.InvalidEvent,
        };
    }
};

fn copyObject(arena: Allocator, value: Json) Error!Json {
    if (value != .object) return error.InvalidEvent;
    var object: std.json.ObjectMap = .empty;
    try object.ensureTotalCapacity(arena, value.object.count());
    for (value.object.keys(), value.object.values()) |key, item| object.putAssumeCapacity(key, item);
    return .{ .object = object };
}

fn equivalent(arena: Allocator, left: Json, right: Json) Error!bool {
    const first = try std.json.Stringify.valueAlloc(arena, left, .{});
    defer arena.free(first);
    const second = try std.json.Stringify.valueAlloc(arena, right, .{});
    defer arena.free(second);
    return std.mem.eql(u8, first, second);
}

fn checkHeader(records: []const Json, id: []const u8) Error!void {
    if (records.len == 0 or !std.mem.eql(u8, model.tag(records[0], "type") orelse "", "session") or
        !std.mem.eql(u8, model.tag(records[0], "id") orelse "", id) or model.millis(records[0], "version") != 1)
        return error.SessionCorrupt;
}

fn storeKey(allocator: Allocator, id: []const u8) Error![]u8 {
    if (!model.validIdentifier(id) or id.len > 4000) return error.InvalidEvent;
    return std.mem.concat(allocator, u8, &.{ "tui/session/", id });
}

fn fromStore(err: engine.StoreError) Error {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        error.RevisionConflict => error.SessionConflict,
        error.IntegrityMismatch => error.SessionCorrupt,
        error.StateTooLarge => error.RecordLimit,
        error.CommitUncertain => error.SessionCommitUncertain,
        else => error.SessionWriteFailed,
    };
}

pub const RecoveredChat = struct {
    arena: std.heap.ArenaAllocator,
    /// Earlier rows borrow from the source records. New interruption rows live in arena.
    records: []const Json,
    receipt: ?Json,

    pub fn deinit(recovered: *RecoveredChat) void {
        recovered.arena.deinit();
        recovered.* = undefined;
    }
};

/// A foreground turn lost with its process is settled in place. A trailing
/// interruption receipt can be appended under the revision that was recovered.
pub fn recoverChat(allocator: Allocator, records: []const Json, at: i64) Error!RecoveredChat {
    var memory: std.heap.ArenaAllocator = .init(allocator);
    errdefer memory.deinit();
    const arena = memory.allocator();
    var recovered: std.ArrayList(Json) = .empty;
    var open: ?Json = null;
    for (records) |record| {
        const kind = model.tag(record, "type") orelse return error.SessionCorrupt;
        if (std.mem.eql(u8, kind, "user")) {
            const steered = model.get(record, "steered") orelse .null;
            if (steered != .bool or !steered.bool) {
                if (open) |prior| {
                    const when = model.millis(record, "at") orelse return error.SessionCorrupt;
                    try recovered.append(arena, try interrupted(arena, prior, when));
                }
                open = record;
            }
        } else if (std.mem.eql(u8, kind, "outcome")) {
            open = null;
        }
        try recovered.append(arena, record);
    }
    const receipt = if (open) |prior| blk: {
        const when = @max(at, model.millis(prior, "at") orelse return error.SessionCorrupt);
        const row = try interrupted(arena, prior, when);
        try recovered.append(arena, row);
        break :blk row;
    } else null;
    return .{ .arena = memory, .records = recovered.items, .receipt = receipt };
}

fn interrupted(arena: Allocator, prior: Json, at: i64) Error!Json {
    const field = model.get(prior, "text") orelse return error.SessionCorrupt;
    if (field != .string) return error.SessionCorrupt;
    return model.json(arena, .{
        .type = "outcome",
        .at = at,
        .prompt = field.string,
        .outcome = .{ ._tag = "interrupted", .headline = "Interrupted" },
    });
}

/// Redacted task data is kept for display and cannot be offered to a runner.
pub fn workerMayResume(tab_record: Json) bool {
    const unsafe = model.get(tab_record, "redacted") orelse .null;
    if (unsafe == .bool and unsafe.bool) return false;
    const tab = model.get(tab_record, "tab") orelse return false;
    const state = model.tag(tab, "status") orelse return false;
    for ([_][]const u8{ "queued", "requested", "running", "waiting", "parked" }) |active| {
        if (std.mem.eql(u8, state, active)) return true;
    }
    return false;
}
