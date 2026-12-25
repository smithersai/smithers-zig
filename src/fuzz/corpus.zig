//! Source-compatible fuzz entries over an injected durable store.
const std = @import("std");
const runner = @import("case_runner.zig");
const state_store = @import("../engine_store.zig");
const replay = @import("replay.zig");
const tape = @import("tape.zig");
const Message = @import("diagnostic.zig").Message;
const Allocator = std.mem.Allocator;
const equals = std.mem.eql;

pub const FuzzError = runner.FuzzError;
pub const Kind = enum { Failure, Input };

pub const Limits = struct {
    replay: replay.Limits = .{},
    max_entry_bytes: usize = 1024 * 1024,
    max_metadata_bytes: usize = 4096,
    max_entries: usize = 512,
    max_store_bytes: usize = 8 * 1024 * 1024,
};

pub const Value = struct { codec: []const u8, text: []const u8 };
pub const Entry = struct {
    kind: Kind,
    revision: []const u8,
    case: replay.Case,
    path: []const u64 = &.{},
    signature: ?[]const u8 = null,
    value: ?Value = null,
    note: ?[]const u8 = null,
};

pub const Decoded = struct {
    arena: std.heap.ArenaAllocator,
    entry: Entry,

    pub fn deinit(decoded: *Decoded) void {
        decoded.arena.deinit();
        decoded.* = undefined;
    }
};

const header = "effect-fuzz 2";
const legacy_header = "effect-fuzz 1";

pub fn encode(allocator: Allocator, entry: Entry, limits: Limits) FuzzError![]u8 {
    try validate(entry, limits);
    const words = tape.encodeWords(allocator, entry.case.generation.words) catch |err| return map(err);
    defer allocator.free(words);
    const schedule = tape.encodeWords(allocator, entry.case.schedule.words) catch |err| return map(err);
    defer allocator.free(schedule);
    var bytes: std.Io.Writer.Allocating = .init(allocator);
    defer bytes.deinit();
    const writer = &bytes.writer;
    writer.print("{s}\nkind {s}\n", .{ header, if (entry.kind == .Failure) "failure" else "input" }) catch return error.OutOfMemory;
    try writeString(writer, "revision", entry.revision);
    writer.print("size {d}\nbias {d}\nnull-prototype {s}\nkey {d}\ntape {s}\nschedule-key {d}\nschedule {s}\n", .{
        entry.case.size,
        entry.case.bias,
        if (entry.case.null_prototype) "true" else "false",
        entry.case.generation.key,
        words,
        entry.case.schedule.key,
        schedule,
    }) catch return error.OutOfMemory;
    if (entry.signature) |signature| try writeString(writer, "signature", signature);
    writer.writeAll("path ") catch return error.OutOfMemory;
    for (entry.path, 0..) |step, index| {
        if (index != 0) writer.writeByte('.') catch return error.OutOfMemory;
        writer.print("{d}", .{step}) catch return error.OutOfMemory;
    }
    writer.writeByte('\n') catch return error.OutOfMemory;
    if (entry.value) |value| {
        try writeString(writer, "codec", value.codec);
        try writeString(writer, "value", value.text);
    }
    if (entry.note) |note| {
        var lines = std.mem.splitScalar(u8, note, '\n');
        while (lines.next()) |line| writer.print("# {s}\n", .{line}) catch return error.OutOfMemory;
    }
    if (bytes.written().len > limits.max_entry_bytes) return error.Corpus;
    return bytes.toOwnedSlice();
}

fn writeString(writer: *std.Io.Writer, name: []const u8, value: []const u8) FuzzError!void {
    writer.print("{s} ", .{name}) catch return error.OutOfMemory;
    std.json.Stringify.value(value, .{}, writer) catch return error.OutOfMemory;
    writer.writeByte('\n') catch return error.OutOfMemory;
}

const Fields = struct {
    allocator: Allocator,
    fields: std.StringHashMapUnmanaged([]const u8) = .empty,
    legacy: bool = false,
    limits: replay.Limits,
    detail: ?*Message,

    fn refuse(fields: Fields, comptime format: []const u8, args: anytype) error{Corpus} {
        if (fields.detail) |detail| detail.set(format, args);
        return error.Corpus;
    }

    fn get(fields: Fields, name: []const u8) FuzzError![]const u8 {
        return fields.fields.get(name) orelse fields.refuse("missing field \"{s}\"", .{name});
    }

    fn string(fields: Fields, name: []const u8) FuzzError![]const u8 {
        const raw = try fields.get(name);
        if (fields.legacy) return raw;
        // The native parser would also build a string from an array of bytes.
        if (!std.mem.startsWith(u8, std.mem.trimStart(u8, raw, " \t\r"), "\""))
            return fields.refuse("field \"{s}\" is not a string", .{name});
        return std.json.parseFromSliceLeaky([]const u8, fields.allocator, raw, .{}) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return fields.refuse("field \"{s}\" is not a string", .{name}),
        };
    }

    fn optional(fields: Fields, name: []const u8) FuzzError!?[]const u8 {
        if (!fields.fields.contains(name)) return null;
        return try fields.string(name);
    }

    fn natural(fields: Fields, raw: []const u8) FuzzError!u64 {
        const digits = for (raw) |byte| {
            if (!std.ascii.isDigit(byte)) break false;
        } else raw.len > 0;
        if (digits) {
            if (std.fmt.parseInt(u64, raw, 10)) |number| {
                if (number <= tape.max_safe_integer) return number;
            } else |_| {}
        }
        return fields.refuse("expected a non-negative integer, got \"{s}\"", .{raw});
    }

    fn words(fields: Fields, name: []const u8) FuzzError![]u32 {
        const raw = try fields.get(name);
        return tape.decodeWords(fields.allocator, raw, fields.limits.max_words) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.WordLimit => return fields.refuse("field \"{s}\" exceeds max_words", .{name}),
            error.InvalidTape, error.InvalidText => return fields.refuse("invalid tape \"{s}\"", .{raw}),
        };
    }

    fn path(fields: Fields) FuzzError![]const u64 {
        const raw = try fields.get("path");
        if (raw.len == 0) return &.{};
        var path_: std.ArrayList(u64) = .empty;
        var steps = std.mem.splitScalar(u8, raw, '.');
        while (steps.next()) |step| {
            if (path_.items.len == fields.limits.max_path) return fields.refuse("field \"path\" exceeds max_path", .{});
            try path_.append(fields.allocator, try fields.natural(step));
        }
        return path_.items;
    }
};

pub fn decode(allocator: Allocator, source: []const u8, limits: Limits) FuzzError!Decoded {
    return decodeDetailed(allocator, source, limits, null);
}

/// Decodes an entry and, when it is refused, explains why in the words of the
/// pinned decoder. Fields are read in the pinned order, so the first fault is
/// the one reported.
pub fn decodeDetailed(allocator: Allocator, source: []const u8, limits: Limits, detail: ?*Message) FuzzError!Decoded {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    errdefer arena.deinit();
    const owner = arena.allocator();
    var fields: Fields = .{ .allocator = owner, .limits = limits.replay, .detail = detail };
    if (source.len > limits.max_entry_bytes) return fields.refuse("the entry exceeds max_entry_bytes", .{});
    if (!std.unicode.utf8ValidateSlice(source)) return fields.refuse("the entry is not UTF-8", .{});
    const text = try owner.dupe(u8, source);
    var lines = std.mem.splitScalar(u8, text, '\n');
    const version = lines.next().?;
    fields.legacy = equals(u8, version, legacy_header);
    if (!fields.legacy and !equals(u8, version, header)) return fields.refuse("expected \"{s}\" on the first line", .{header});
    while (lines.next()) |line| {
        if (line.len == 0 or line[0] == '#') continue;
        const position = std.mem.findScalar(u8, line, ' ') orelse line.len;
        const name = line[0..position];
        const raw = if (position == line.len) "" else line[position + 1 ..];
        const slot = try fields.fields.getOrPut(owner, name);
        if (slot.found_existing) return fields.refuse("duplicate field \"{s}\"", .{name});
        slot.value_ptr.* = raw;
    }
    const kind_str = try fields.get("kind");
    const kind: Kind = if (equals(u8, kind_str, "input"))
        .Input
    else if (equals(u8, kind_str, "failure"))
        .Failure
    else
        return fields.refuse("unknown kind \"{s}\"", .{kind_str});
    const codec = try fields.optional("codec");
    const revision = try fields.string("revision");
    const size = try fields.natural(try fields.get("size"));
    const bias = try fields.natural(try fields.get("bias"));
    if (bias < 2 or bias > 6) return fields.refuse("expected a bias between 2 and 6, got {d}", .{bias});
    const proto = try fields.get("null-prototype");
    if (!equals(u8, proto, "true") and !equals(u8, proto, "false")) return fields.refuse("expected true or false, got \"{s}\"", .{proto});
    var entry: Entry = .{
        .kind = kind,
        .revision = revision,
        .case = .{
            .size = size,
            .bias = @intCast(bias),
            .null_prototype = equals(u8, proto, "true"),
            .generation = .{ .key = try fields.natural(try fields.get("key")), .words = try fields.words("tape") },
            .schedule = .{ .key = try fields.natural(try fields.get("schedule-key")), .words = try fields.words("schedule") },
        },
        .signature = if (kind == .Failure) try fields.string("signature") else try fields.optional("signature"),
    };
    if (kind == .Failure and !replay.validSignature(entry.signature.?))
        return fields.refuse("\"{s}\" is not a failure signature", .{entry.signature.?});
    entry.path = try fields.path();
    if (codec) |id| entry.value = .{ .codec = id, .text = try fields.string("value") };
    validate(entry, limits) catch return fields.refuse("a field exceeds its native limit", .{});
    return .{ .arena = arena, .entry = entry };
}

fn boundedText(text: []const u8, limit: usize) bool {
    return text.len <= limit and std.unicode.utf8ValidateSlice(text);
}

fn validate(entry: Entry, limits: Limits) FuzzError!void {
    if (!entry.case.valid() or !boundedText(entry.revision, limits.max_metadata_bytes)) return error.Corpus;
    if (entry.case.generation.words.len > limits.replay.max_words or entry.case.schedule.words.len > limits.replay.max_words or
        entry.path.len > limits.replay.max_path) return error.Corpus;
    for (entry.path) |step| if (step > tape.max_safe_integer) return error.Corpus;
    if (entry.signature) |sig| {
        if (!boundedText(sig, limits.replay.max_signature_bytes)) return error.Corpus;
        if (entry.kind == .Failure and !replay.validSignature(sig)) return error.Corpus;
    } else if (entry.kind == .Failure) return error.Corpus;
    if (entry.value) |value| {
        if (!boundedText(value.codec, limits.max_metadata_bytes) or !boundedText(value.text, limits.max_entry_bytes)) return error.Corpus;
    }
    if (entry.note) |note| if (!boundedText(note, limits.max_entry_bytes)) return error.Corpus;
}

pub fn inputKey(encoded: []const u8) FuzzError![16]u8 {
    return tape.hashHex(encoded) catch return error.Corpus;
}

pub fn failureKey(allocator: Allocator, revision: []const u8, signature: []const u8, token: []const u8, encoded: ?Value) FuzzError![16]u8 {
    const namespace, const material = if (encoded) |value| .{ value.codec, value.text } else .{ revision, token };
    const content = try std.fmt.allocPrint(allocator, "failure\x00{s}\x00{s}\x00{s}", .{ signature, namespace, material });
    defer allocator.free(content);
    return tape.hashHex(content) catch return error.Corpus;
}

pub const StoredEntry = struct {
    kind: Kind,
    key: []const u8,
    text: []const u8,
};

pub const Snapshot = struct {
    arena: std.heap.ArenaAllocator,
    entries: []StoredEntry,
    revision: ?u64,

    pub fn deinit(snapshot: *Snapshot) void {
        snapshot.arena.deinit();
        snapshot.* = undefined;
    }
};

/// The pinned Fuzz.Store contract. Adapters own directory handles or backend
/// state; the caller owns the returned snapshot.
pub const Port = struct {
    context: *const anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        load: *const fn (*const anyopaque, Allocator, std.Io, []const u8) FuzzError!Snapshot,
        save: *const fn (*const anyopaque, Allocator, std.Io, []const u8, StoredEntry) FuzzError!void,
    };

    pub fn load(port: Port, allocator: Allocator, io: std.Io, id: []const u8) FuzzError!Snapshot {
        return port.vtable.load(port.context, allocator, io, id);
    }

    pub fn save(port: Port, allocator: Allocator, io: std.Io, id: []const u8, entry: StoredEntry) FuzzError!void {
        return port.vtable.save(port.context, allocator, io, id, entry);
    }
};

pub const MemoryStore = @import("memory_corpus.zig").MemoryStore;

/// An ordered, bounded store using the native atomic replacement contract.
/// Every load orders failures first, then inputs, with lexical keys in each
/// group, matching the original file corpus. Callers may inject any backend
/// that implements versioned compare-and-swap.
pub const Store = struct {
    backend: state_store.Store,
    limits: Limits = .{},

    const port: Port.VTable = .{ .load = loadPort, .save = savePort };

    pub fn service(store: *const Store) Port {
        return .{ .context = store, .vtable = &port };
    }

    fn loadPort(context: *const anyopaque, allocator: Allocator, io: std.Io, id: []const u8) FuzzError!Snapshot {
        const store: *const Store = @ptrCast(@alignCast(context));
        return store.load(allocator, io, id);
    }

    fn savePort(context: *const anyopaque, allocator: Allocator, io: std.Io, id: []const u8, entry: StoredEntry) FuzzError!void {
        const store: *const Store = @ptrCast(@alignCast(context));
        return store.save(allocator, io, id, entry);
    }

    pub fn load(store: Store, allocator: Allocator, io: std.Io, id: []const u8) FuzzError!Snapshot {
        const resource = try resourceId(allocator, id);
        defer allocator.free(resource);
        return store.loadResource(allocator, io, resource);
    }

    fn loadResource(store: Store, allocator: Allocator, io: std.Io, resource: []const u8) FuzzError!Snapshot {
        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        const owner = arena.allocator();
        var raw = (store.backend.load(owner, io, resource) catch |err| return map(err)) orelse
            return .{ .arena = arena, .entries = &.{}, .revision = null };
        defer raw.deinit(owner);
        if (raw.bytes.len > store.limits.max_store_bytes) return error.Corpus;
        const wire = std.json.parseFromSliceLeaky(Wire, owner, raw.bytes, .{ .allocate = .alloc_always }) catch |err| return map(err);
        if (wire.version != 1 or wire.entries.len > store.limits.max_entries) return error.Corpus;
        for (wire.entries, 0..) |entry, index| {
            try checkStored(entry, store.limits);
            if (index != 0 and !lessThan({}, wire.entries[index - 1], entry)) return error.Corpus;
        }
        return .{ .arena = arena, .entries = wire.entries, .revision = raw.revision };
    }

    pub fn save(store: Store, allocator: Allocator, io: std.Io, id: []const u8, entry: StoredEntry) FuzzError!void {
        try checkStored(entry, store.limits);
        const resource = try resourceId(allocator, id);
        defer allocator.free(resource);
        // Watch for a competing writer's publication and retry against the
        // full new snapshot. Uncertain commits are resolved by a later load.
        for (0..4) |_| {
            var snapshot = try store.loadResource(allocator, io, resource);
            defer snapshot.deinit();
            const owner = snapshot.arena.allocator();
            var entries: std.ArrayList(StoredEntry) = .empty;
            try entries.appendSlice(owner, snapshot.entries);
            var replaced = false;
            for (entries.items) |*previous| {
                if (previous.kind != entry.kind or !equals(u8, previous.key, entry.key)) continue;
                if (equals(u8, previous.text, entry.text)) return;
                previous.* = entry;
                replaced = true;
                break;
            }
            if (!replaced) {
                if (entries.items.len >= store.limits.max_entries) return error.Corpus;
                try entries.append(owner, entry);
                std.mem.sort(StoredEntry, entries.items, {}, lessThan);
            }
            var total: usize = 0;
            for (entries.items) |item| {
                total = std.math.add(usize, total, item.text.len) catch return error.Corpus;
                if (total > store.limits.max_store_bytes) return error.Corpus;
            }
            const encoded = try std.json.Stringify.valueAlloc(owner, Wire{ .version = 1, .entries = entries.items }, .{});
            if (encoded.len > store.limits.max_store_bytes) return error.Corpus;
            const committed = publish(store.backend, owner, io, resource, snapshot.revision, encoded);
            _ = committed catch |err| switch (err) {
                error.RevisionConflict => continue,
                else => return map(err),
            };
            return;
        }
        return error.Corpus;
    }
};

fn publish(store: state_store.Store, allocator: Allocator, io: std.Io, resource: []const u8, revision: ?u64, bytes: []const u8) state_store.StoreError!u64 {
    try io.checkCancel();
    const protection = io.swapCancelProtection(.blocked);
    defer _ = io.swapCancelProtection(protection);
    return store.commit(allocator, io, resource, revision, bytes);
}

const Wire = struct { version: u8, entries: []StoredEntry };

fn resourceId(allocator: Allocator, id: []const u8) FuzzError![]u8 {
    if (id.len == 0 or !boundedText(id, 1024) or std.mem.findScalar(u8, id, 0) != null) return error.Configuration;
    return std.fmt.allocPrint(allocator, "fuzz/corpus/v1/{s}", .{id});
}

fn checkStored(entry: StoredEntry, limits: Limits) FuzzError!void {
    if (entry.key.len != 16 or !boundedText(entry.text, limits.max_entry_bytes)) return error.Corpus;
    for (entry.key) |byte| if (!std.ascii.isDigit(byte) and (byte < 'a' or byte > 'f')) return error.Corpus;
}

fn lessThan(_: void, first: StoredEntry, second: StoredEntry) bool {
    if (first.kind != second.kind) return first.kind == .Failure;
    return std.mem.lessThan(u8, first.key, second.key);
}

fn map(err: anyerror) FuzzError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        else => error.Corpus,
    };
}
