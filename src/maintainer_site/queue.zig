//! Read-only maintainer queue and coverage projections.
const std = @import("std");
const crypto = @import("../crypto.zig");
const files = @import("files.zig");
const receipts = @import("receipts.zig");
const dates = @import("dates.zig");
const wire = @import("wire.zig");

const Allocator = std.mem.Allocator;
const Arena = std.heap.ArenaAllocator;
const Json = wire.Json;
const Object = wire.Object;
pub const Error = files.HostError || receipts.Error || error{ReadFailed};
const maximum_items = 12_000;
const maximum_assets = 4096;
const maximum_fingerprint_bytes = 256 * 1024 * 1024;
const maximum_context_bytes = 1024 * 1024;

pub const FileIdentity = struct { device: u64, inode: u64, changed_ns: i128, modified_ns: i128, size: u64 };
pub const Input = struct {
    queue_json: ?[]const u8,
    queue_identity: ?FileIdentity = null,
    answers_jsonl: []const u8 = "",
    coverage_json: ?[]const u8 = null,
};
pub const CaptureLimits = struct {
    queue_bytes: usize = wire.maximum_document,
    answers_bytes: usize = receipts.maximum_journal,
    coverage_bytes: usize = wire.maximum_document,
};
pub const ReadSource = struct {
    context: ?*anyopaque,
    /// Captures the read-side documents, including coverage, once per
    /// snapshot. All bytes borrow the request arena.
    capture: *const fn (?*anyopaque, Allocator, std.Io, CaptureLimits) Error!Input,
};
pub const Context = struct {
    context: ?*const anyopaque = null,
    /// Returns the sanitized context HTML used in the receipt digest. A
    /// host importing old digests supplies the pinned renderer's output.
    render: *const fn (?*const anyopaque, Allocator, []const u8) Error![]const u8,
};
pub const Last = struct { itemId: []const u8, answerId: []const u8, title: []const u8, action: receipts.Action, at: ?[]const u8 };
pub const Queue = struct {
    version: Json,
    generatedAt: Json,
    missing: bool,
    @"error": ?[]const u8,
    items: []const Json,
    last: ?Last,
};
pub const Stats = struct { doneToday: usize, remaining: Json, total: usize, all: usize, coverage: ?f64 };
pub const Snapshot = struct {
    queue: Queue,
    stats: Stats,
    next_snooze_expiry: ?i64,
    reviewed: []const Json,
    coverage_document: Json,

    pub fn item(snapshot: Snapshot, id: []const u8) ?Json {
        for (snapshot.reviewed) |entry| {
            if (same(wire.text(entry, "id") orelse continue, id)) return entry;
        }
        return null;
    }
};

/// One maintainer queue host. Serialize operations on a Reader. The cache
/// owns only the previous valid queue bytes, independent of read results.
pub const Reader = struct {
    allocator: Allocator,
    source: ReadSource,
    clock: dates.Clock,
    digester: crypto.Digest,
    context: Context,
    attachments: ?files.Resolver = null,
    cached: ?[]u8 = null,
    identity: ?FileIdentity = null,
    parse_failed: bool = false,

    pub fn deinit(reader: *Reader) void {
        if (reader.cached) |raw| reader.allocator.free(raw);
        reader.* = undefined;
    }

    /// Returned snapshots and all their strings live in the supplied arena.
    pub fn snapshot(reader: *Reader, result: *Arena, io: std.Io) Error!Snapshot {
        try io.checkCancel();
        var temporary: Arena = .init(result.child_allocator);
        defer temporary.deinit();
        const scratch = temporary.allocator();
        const output = result.allocator();
        const input = try reader.source.capture(reader.source.context, scratch, io, .{});
        const queue = try reader.loadQueue(output, input);
        const coverage = if (input.coverage_json) |raw| try parseCoverage(output, raw) else .null;
        const sliced = wire.field(coverage, "slices");
        const now = try reader.clock.now_ms(reader.clock.context, io);
        const replay = try receipts.Replay.fromText(scratch, reader.digester, input.answers_jsonl);
        var fingerprints: Fingerprints = .{ .resolver = reader.attachments, .digester = reader.digester, .allocator = result.child_allocator, .io = io };
        var reviewed: std.ArrayList(Json) = .empty;
        const entries = wire.field(queue, "items");
        if (entries == .array) {
            if (entries.array.items.len > maximum_items) return error.ResourceLimit;
            for (entries.array.items) |entry| {
                if (wire.text(entry, "id") == null) continue;
                try io.checkCancel();
                try reviewed.append(output, try reader.review(output, scratch, &fingerprints, entry, replay, sliced));
            }
        }
        std.mem.sort(Json, reviewed.items, {}, priority);
        var visible: std.ArrayList(Json) = .empty;
        var remaining: Object = .{};
        for (reviewed.items) |entry| {
            if (replay.hidden(entry, reader.clock, now)) continue;
            const kind = wire.text(entry, "kind") orelse "undefined";
            const count = try remaining.getOrPut(output, kind);
            if (count.found_existing) {
                count.value_ptr.integer += 1;
            } else {
                count.value_ptr.* = .{ .integer = 1 };
            }
            try visible.append(output, entry);
        }
        const last = if (replay.last()) |answer| try projectLast(output, answer) else null;
        const items = try visible.toOwnedSlice(output);
        return .{
            .queue = .{
                .version = if (wire.field(queue, "version") == .null) .{ .integer = 1 } else wire.field(queue, "version"),
                .generatedAt = wire.field(queue, "generatedAt"),
                .missing = input.queue_json == null,
                .@"error" = if (reader.parse_failed) "invalid queue JSON" else null,
                .items = items,
                .last = last,
            },
            .stats = .{
                .doneToday = replay.doneToday(reader.clock, now),
                .remaining = .{ .object = remaining },
                .total = items.len,
                .all = reviewed.items.len,
                .coverage = coveragePercent(coverage),
            },
            .next_snooze_expiry = replay.nextExpiry(reviewed.items, reader.clock, now),
            .reviewed = try reviewed.toOwnedSlice(output),
            .coverage_document = coverage,
        };
    }

    fn loadQueue(reader: *Reader, output: Allocator, input: Input) Error!Json {
        const raw = input.queue_json orelse return .null;
        if (reader.identity != null and input.queue_identity != null and std.meta.eql(reader.identity.?, input.queue_identity.?)) {
            return reader.previous(output);
        }
        const parsed = wire.parse(output, raw, wire.maximum_document) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                reader.parse_failed = true;
                reader.identity = input.queue_identity;
                return reader.previous(output);
            },
        };
        if (parsed.value == .null) {
            parsed.deinit();
            reader.parse_failed = true;
            reader.identity = input.queue_identity;
            return reader.previous(output);
        }
        const cached = try reader.allocator.dupe(u8, raw);
        if (reader.cached) |previous_bytes| reader.allocator.free(previous_bytes);
        reader.cached = cached;
        reader.identity = input.queue_identity;
        reader.parse_failed = false;
        return parsed.value;
    }

    fn previous(reader: *const Reader, output: Allocator) Error!Json {
        const raw = reader.cached orelse return .null;
        return (try wire.parse(output, raw, wire.maximum_document)).value;
    }

    fn review(reader: *const Reader, output: Allocator, scratch: Allocator, fingerprints: *Fingerprints, raw: Json, replay: receipts.Replay, slices: Json) Error!Json {
        var result: Object = .{};
        try result.ensureTotalCapacity(output, raw.object.count() + 5);
        for (raw.object.keys(), raw.object.values()) |key, value| result.putAssumeCapacityNoClobber(key, value);
        const context = wire.text(raw, "context") orelse "";
        const rendered = if (context.len == 0) "" else try reader.context.render(reader.context.context, output, context);
        if (rendered.len > maximum_context_bytes) return error.ResourceLimit;
        try result.put(output, "contextHtml", wire.str(rendered));
        if (same(wire.text(raw, "kind") orelse "", "verify")) {
            const linked = replay.verify(wire.text(raw, "answerRef"));
            try result.put(output, "verifies", if (linked) |answer| try projectedAnswer(output, answer) else .null);
        }
        const files_in_item = wire.field(raw, "files");
        var commit = wire.text(raw, "commit") orelse "";
        const id = wire.text(raw, "id").?;
        if (commit.len == 0 and files_in_item == .array and files_in_item.array.items.len != 0) {
            const inherited = wire.text(wire.field(slices, id), "commit") orelse "";
            if (inherited.len != 0) {
                try result.put(output, "commit", wire.str(inherited));
                commit = inherited;
            }
        }
        var inspected: Object = .{};
        if (commit.len == 0 and files_in_item == .array) {
            for (files_in_item.array.items) |entry| {
                const path = filePath(entry) orelse continue;
                try fingerprints.capture(output, scratch, &inspected, path);
            }
        }
        const current: Json = .{ .object = result };
        for ([_][]const u8{ "media", "before", "after", "links" }) |source| {
            try fingerprints.media(output, scratch, &inspected, wire.field(current, source));
        }
        const assets: Json = .{ .object = inspected };
        // Hash the spread item and assets before installing the digest fields.
        var parts: [2]Json = .{ current, assets };
        var input: std.json.Array = .init(scratch);
        input.items = &parts;
        input.capacity = parts.len;
        const bytes = try wire.serialize(scratch, .{ .array = input });
        defer scratch.free(bytes);
        const fingerprint = try reader.digester.digest(bytes);
        try result.put(output, "assets", assets);
        try result.put(output, "digest", wire.str(try output.dupe(u8, &fingerprint)));
        return .{ .object = result };
    }
};

const Fingerprints = struct {
    resolver: ?files.Resolver,
    digester: crypto.Digest,
    allocator: Allocator,
    io: std.Io,
    total: usize = 0,
    cache: std.StringHashMapUnmanaged(Json) = .empty,

    fn capture(state: *Fingerprints, output: Allocator, scratch: Allocator, assets: *Object, path: []const u8) Error!void {
        if (assets.contains(path)) return;
        if (state.cache.get(path)) |hash| return assets.put(output, path, hash);
        if (state.cache.count() == maximum_assets) return error.ResourceLimit;
        const hash = try state.read(output, path);
        try state.cache.put(scratch, path, hash);
        try assets.put(output, path, hash);
    }

    fn read(state: *Fingerprints, output: Allocator, path: []const u8) Error!Json {
        const resolver = state.resolver orelse return .null;
        const resolution = try resolver.resolve(state.allocator, state.io, path);
        var file = switch (resolution) {
            .ok => |ok| ok,
            .refused => return .null,
        };
        defer file.deinit();
        if (file.stat.size > maximum_fingerprint_bytes - state.total) return error.ResourceLimit;
        const bytes = file.readAll(state.allocator) catch |err| return ioFailure(err);
        defer state.allocator.free(bytes);
        state.total += bytes.len;
        const hash = try state.digester.digest(bytes);
        return wire.str(try output.dupe(u8, &hash));
    }

    fn media(state: *Fingerprints, output: Allocator, scratch: Allocator, assets: *Object, value: Json) Error!void {
        switch (value) {
            .array => |array| for (array.items) |part| try state.media(output, scratch, assets, part),
            .object => {
                if (wire.text(value, "path")) |path| try state.capture(output, scratch, assets, path);
                if (wire.text(value, "chapters")) |path| try state.capture(output, scratch, assets, path);
                try state.media(output, scratch, assets, wire.field(value, "media"));
            },
            else => {},
        }
    }
};

pub fn filePath(value: Json) ?[]const u8 {
    if (value != .string) return wire.text(value, "path");
    const path = value.string;
    const colon = std.mem.lastIndexOfScalar(u8, path, ':') orelse return path;
    const position = path[colon + 1 ..];
    if (std.mem.indexOfScalar(u8, position, '-')) |dash| {
        if (wire.digits(position[0..dash]) and wire.digits(position[dash + 1 ..])) return path[0..colon];
    } else if (wire.digits(position)) return path[0..colon];
    return path;
}

pub fn coveragePercent(value: Json) ?f64 {
    var percent = wire.field(value, "percent");
    if (percent == .null) {
        const slices = wire.field(value, "slices");
        if (slices != .object) return null;
        var total: f64 = 0;
        var reviewed: f64 = 0;
        for (slices.object.values()) |slice| {
            const lines = wire.number(wire.field(slice, "lines"));
            total += lines;
            const status = wire.text(slice, "status") orelse "";
            if (same(status, "reviewed") or same(status, "approved")) reviewed += lines;
        }
        if (total == 0) return null;
        percent = .{ .float = (100 * reviewed) / total };
    }
    const value_number: f64 = switch (percent) {
        .float => |n| n,
        .integer => |n| @floatFromInt(n),
        .number_string => |n| std.fmt.parseFloat(f64, n) catch return null,
        else => return null,
    };
    return if (std.math.isFinite(value_number)) @floor(value_number * 10 + 0.5) / 10 else null;
}

fn parseCoverage(output: Allocator, raw: []const u8) Error!Json {
    const parsed = wire.parse(output, raw, wire.maximum_document) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .null,
    };
    return parsed.value;
}

fn priority(_: void, left: Json, right: Json) bool {
    return wire.number(wire.field(left, "priority")) > wire.number(wire.field(right, "priority"));
}

fn projectedAnswer(output: Allocator, answer: receipts.Answer) Allocator.Error!Json {
    var object: Object = .{};
    try object.put(output, "itemId", wire.str(try output.dupe(u8, answer.itemId)));
    try object.put(output, "title", wire.str(try output.dupe(u8, answer.title)));
    try object.put(output, "action", wire.str(@tagName(answer.action)));
    try object.put(output, "option", if (answer.option) |value| wire.str(try output.dupe(u8, value)) else .null);
    try object.put(output, "text", wire.str(try output.dupe(u8, answer.text)));
    if (answer.at) |at| try object.put(output, "at", wire.str(try output.dupe(u8, at)));
    return .{ .object = object };
}

fn projectLast(output: Allocator, answer: receipts.Answer) Allocator.Error!Last {
    return .{
        .itemId = try output.dupe(u8, answer.itemId),
        .answerId = try output.dupe(u8, answer.answerId),
        .title = try output.dupe(u8, answer.title),
        .action = answer.action,
        .at = if (answer.at) |at| try output.dupe(u8, at) else null,
    };
}

pub fn ioFailure(err: files.IoError) Error {
    return switch (err) {
        error.OutOfMemory, error.Canceled => |host| host,
        else => error.ReadFailed,
    };
}

fn same(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}
