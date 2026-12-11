//! Pinned hosted shard protocol v2 and canonical command identity.
const std = @import("std");
const canonical = @import("../canonical.zig");
const crypto = @import("../crypto.zig");
const json = @import("../rpc/json.zig");

pub const version = 2;
pub const max_safe_integer = json.max_safe_integer;
pub const Limits = json.Limits;
pub const Json = json.Json;
pub const DecodeError = json.DecodeError;
pub const Key = [2][]const u8;
pub const Position = struct { shard: []const u8, epoch: u64, seq: u64 };
pub const Entry = struct { seq: u64, epoch: u64, key: Key, stream: []const u8, events: []const Json };
pub const Snapshot = struct { position: Position, state: Json };
pub const StreamKind = enum { repo, @"repo-maint", person, run, conv, doc, github };

pub const Command = struct {
    key: Key,
    stream: []const u8,
    payload: Json,

    pub fn validate(command: Command) error{InvalidPayload}!void {
        if (!nonEmpty(command.key[0]) or !nonEmpty(command.key[1])) return error.InvalidPayload;
        _ = try streamKind(command.stream);
    }

    pub fn hash(command: Command, allocator: std.mem.Allocator, digest: crypto.Digest) (canonical.CanonicalError || crypto.DigestError)![64]u8 {
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        var content: json.Object = .{};
        try content.put(scratch, "stream", .{ .string = command.stream });
        try content.put(scratch, "payload", command.payload);
        const bytes = try canonical.serialize(scratch, .{ .object = content });
        return digest.digest(bytes);
    }
};

pub const Submit = struct {
    version: u8 = 2,
    shard: []const u8,
    epoch: u64,
    command: Command,

    pub fn validate(submit: Submit) error{InvalidPayload}!void {
        if (submit.version != version or !nonEmpty(submit.shard) or submit.epoch > max_safe_integer) return error.InvalidPayload;
        try submit.command.validate();
    }

    pub fn decode(allocator: std.mem.Allocator, input: []const u8, limits: Limits) DecodeError!std.json.Parsed(Submit) {
        const doc = try json.parse(allocator, input, limits);
        errdefer doc.deinit();
        const value = try read(doc.value);
        return .{ .arena = doc.arena, .value = value };
    }

    pub fn read(input: Json) error{InvalidPayload}!Submit {
        const object = try json.object(input);
        if (try json.natur(object, "version") != version) return error.InvalidPayload;
        const command = try json.object(try json.require(object, "command"));
        const key = try json.require(command, "key");
        if (key != .array or key.array.items.len != 2) return error.InvalidPayload;
        const value: Submit = .{
            .shard = try json.field(object, "shard"),
            .epoch = try json.natur(object, "epoch"),
            .command = .{
                .key = .{ try json.string(key.array.items[0]), try json.string(key.array.items[1]) },
                .stream = try json.field(command, "stream"),
                .payload = try json.require(command, "payload"),
            },
        };
        try value.validate();
        return value;
    }
};

const Positioned = struct { key: Key, position: Position };
pub const SubmitResult = union(enum) {
    Accepted: Positioned,
    Duplicate: Positioned,
    Refused: struct { key: Key, shard: []const u8, reason: []const u8 },
    StaleEpoch: struct { key: Key, shard: []const u8, epoch: u64 },
    IdempotencyConflict: struct { key: Key, shard: []const u8, position: ?Position },

    pub fn jsonStringify(result: SubmitResult, stream: *std.json.Stringify) std.Io.Writer.Error!void {
        return writeTagged(result, stream);
    }
};

pub const QueryPair = struct { name: []const u8, value: []const u8 };
pub const Pull = struct {
    version: u8 = 2,
    shard: []const u8,
    epoch: u64,
    after: u64,
    limit: u64,

    /// Query pairs are already URL-decoded. Object.fromEntries uses the last
    /// occurrence of a repeated field.
    pub fn fromQuery(pairs: []const QueryPair) error{InvalidPayload}!Pull {
        const Name = enum { v, shard, epoch, after, limit };
        var fields: [5]?[]const u8 = @splat(null);
        for (pairs) |pair| {
            const name = std.meta.stringToEnum(Name, pair.name) orelse continue;
            fields[@backingInt(name)] = pair.value;
        }
        if (try toNatural(fields[@backingInt(Name.v)] orelse return error.InvalidPayload) != version)
            return error.InvalidPayload;
        const pull: Pull = .{
            .shard = fields[@backingInt(Name.shard)] orelse return error.InvalidPayload,
            .epoch = try toNatural(fields[@backingInt(Name.epoch)] orelse return error.InvalidPayload),
            .after = try toNatural(fields[@backingInt(Name.after)] orelse return error.InvalidPayload),
            .limit = try toNatural(fields[@backingInt(Name.limit)] orelse return error.InvalidPayload),
        };
        try pull.validate();
        return pull;
    }

    pub fn validate(pull: Pull) error{InvalidPayload}!void {
        if (pull.version != version or !std.unicode.utf8ValidateSlice(pull.shard) or pull.epoch > max_safe_integer or
            pull.after > max_safe_integer or pull.limit == 0 or pull.limit > max_safe_integer) return error.InvalidPayload;
    }
};

pub const PullResult = union(enum) {
    Page: struct { shard: []const u8, epoch: u64, entries: []const Entry, through: u64, head: u64, done: bool },
    Resync: struct { shard: []const u8, epoch: u64, snapshotSeq: u64 },

    pub fn jsonStringify(result: PullResult, stream: *std.json.Stringify) std.Io.Writer.Error!void {
        return writeTagged(result, stream);
    }
};

pub fn streamKind(text: []const u8) error{InvalidPayload}!StreamKind {
    const split = std.mem.indexOfScalar(u8, text, ':') orelse return error.InvalidPayload;
    const kind = std.meta.stringToEnum(StreamKind, text[0..split]) orelse return error.InvalidPayload;
    const name = text[split + 1 ..];
    if (!nonEmpty(name) or std.mem.indexOfAny(u8, name, "\r\n") != null or
        std.mem.indexOf(u8, name, "\u{2028}") != null or std.mem.indexOf(u8, name, "\u{2029}") != null) return error.InvalidPayload;
    return kind;
}

fn nonEmpty(text: []const u8) bool {
    return text.len != 0 and std.unicode.utf8ValidateSlice(text);
}

fn toNatural(raw: []const u8) error{InvalidPayload}!u64 {
    const view = std.unicode.Utf8View.init(raw) catch return error.InvalidPayload;
    var points = view.iterator();
    var start: ?usize = null;
    var end: usize = 0;
    while (true) {
        const offset = points.i;
        const point = points.nextCodepoint() orelse break;
        switch (point) {
            9...13, 32, 0xa0, 0x1680, 0x2000...0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff => {},
            else => {
                if (start == null) start = offset;
                end = points.i;
            },
        }
    }
    const text = raw[start orelse return 0 .. end];
    if (text.len > 2 and text[0] == '0') {
        const radix: u8 = switch (std.ascii.toLower(text[1])) {
            'x' => 16,
            'o' => 8,
            'b' => 2,
            else => 0,
        };
        if (radix != 0) {
            if (std.mem.indexOfScalar(u8, text, '_') != null) return error.InvalidPayload;
            for (text[2..]) |byte| if (!std.ascii.isHex(byte)) return error.InvalidPayload;
            const value = std.fmt.parseInt(u64, text[2..], radix) catch return error.InvalidPayload;
            return if (value <= max_safe_integer) value else error.InvalidPayload;
        }
    }
    for (text) |byte| switch (byte) {
        '0'...'9', '+', '-', 'e', 'E', '.' => {},
        else => return error.InvalidPayload,
    };
    const value = std.fmt.parseFloat(f64, text) catch return error.InvalidPayload;
    if (!std.math.isFinite(value) or value < 0 or value > max_safe_integer or @trunc(value) != value) return error.InvalidPayload;
    return @intFromFloat(value);
}

fn writeTagged(value: anytype, stream: *std.json.Stringify) std.Io.Writer.Error!void {
    try stream.beginObject();
    try stream.objectField("_tag");
    try stream.write(@tagName(value));
    switch (value) {
        inline else => |record| {
            inline for (@typeInfo(@TypeOf(record)).@"struct".field_names) |name| {
                try stream.objectField(name);
                try stream.write(@field(record, name));
            }
        },
    }
    try stream.endObject();
}
