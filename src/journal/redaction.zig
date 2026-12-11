const std = @import("std");
const model = @import("model.zig");

pub const placeholder = "[REDACTED]";
pub const max_depth = 256;

/// Reproduces structural credential redaction and serves as the injection port
/// for deployment-specific text rules. Returned values live in the call arena.
pub const Redactor = struct {
    context: ?*anyopaque,
    apply_fn: *const fn (?*anyopaque, std.mem.Allocator, std.json.Value, usize) model.JournalError!std.json.Value,

    pub const structural: Redactor = .{ .context = null, .apply_fn = applyStructural };

    pub fn apply(
        redactor: Redactor,
        arena: std.mem.Allocator,
        value: std.json.Value,
        budget: usize,
    ) model.JournalError!std.json.Value {
        return redactor.apply_fn(redactor.context, arena, value, budget);
    }
};

const suffixes = [_][]const u8{
    "auth",            "authorization", "cookie",     "apikey",     "token",            "password",      "passphrase",    "secret",
    "secretaccesskey", "credential",    "dsn",        "connection", "connectionstring", "connectionuri", "connectionurl", "secretkey",
    "privatekey",      "sshkey",        "signingkey", "signature",  "encryptionkey",    "session",       "sessionkey",
};

pub fn isSensitiveKey(key: []const u8) bool {
    if (endsWithAscii(key, "key") and (key.len == 3 or !std.ascii.isAlphanumeric(key[key.len - 4]))) return true;
    var buffer: [32]u8 = undefined;
    const tail = scanTail(key, &buffer);
    for (suffixes) |suffix| if (std.mem.endsWith(u8, tail, suffix)) return true;
    return false;
}

fn scanTail(key: []const u8, buffer: *[32]u8) []const u8 {
    var i = key.len;
    var start = buffer.len;
    var strip_plural = true;
    while (i != 0 and start != 0) {
        i -= 1;
        const char = std.ascii.toLower(key[i]);
        if (!std.ascii.isAlphanumeric(char)) continue;
        if (strip_plural) {
            strip_plural = false;
            if (char == 's') continue;
        }
        start -= 1;
        buffer[start] = char;
    }
    return buffer[start..];
}

fn endsWithAscii(text: []const u8, suffix: []const u8) bool {
    return text.len >= suffix.len and std.ascii.eqlIgnoreCase(text[text.len - suffix.len ..], suffix);
}

fn tokenCount(key: []const u8, value: std.json.Value) bool {
    const number: f64 = switch (value) {
        .integer => |n| @floatFromInt(n),
        .float => |n| n,
        .number_string => |s| std.fmt.parseFloat(f64, s) catch return false,
        else => return false,
    };
    if (!(number >= 0 and number <= @as(f64, @floatFromInt(model.max_timestamp))) or number != @trunc(number)) {
        return false;
    }
    if (endsWithAscii(key, "tokens")) return true;
    var buffer: [32]u8 = undefined;
    const tail = scanTail(key, &buffer);
    for ([_][]const u8{ "inputtoken", "outputtoken", "cachedinputtoken", "reasoningtoken", "totaltoken" }) |counter| {
        if (std.mem.eql(u8, tail, counter)) return true;
    }
    return false;
}

fn sensitiveText(text: []const u8) bool {
    const prefixes = [_][]const u8{
        "Bearer ",                         "-----BEGIN PRIVATE KEY-----", "-----BEGIN OPENSSH PRIVATE KEY-----",
        "-----BEGIN RSA PRIVATE KEY-----", "ghp_",                        "gho_",
        "github_pat_",                     "sk-proj-",                    "sk-ant-",
        "xoxb-",                           "xoxp-",
    };
    for (prefixes) |prefix| if (std.ascii.findIgnoreCase(text, prefix) != null) return true;

    var remaining = text;
    while (std.mem.indexOf(u8, remaining, "://")) |index| {
        remaining = remaining[index + 3 ..];
        var authority = std.mem.splitAny(u8, remaining, "/?# \t\r\n\"'");
        if (std.mem.indexOfScalar(u8, authority.first(), '@') != null) return true;
    }
    var fields = std.mem.tokenizeAny(u8, text, " \t\r\n\"'`{},[];");
    while (fields.next()) |field| {
        const delimiter = std.mem.indexOfAny(u8, field, "=:") orelse continue;
        const key = field[0..delimiter];
        if (isSensitiveKey(key) and !tokenCount(key, .{ .number_string = field[delimiter + 1 ..] })) return true;
    }
    return false;
}

const Traversal = struct {
    allocator: std.mem.Allocator,
    budget: usize,
    ancestors: [max_depth + 1]usize = undefined,

    fn spend(walk: *Traversal, size: usize) model.JournalError!void {
        if (size > walk.budget) return error.InvalidEvent;
        walk.budget -= size;
    }

    fn seen(walk: *Traversal, identity: usize, depth: usize) bool {
        for (walk.ancestors[0..depth]) |ancestor| if (ancestor == identity) return true;
        walk.ancestors[depth] = identity;
        return false;
    }

    fn visit(walk: *Traversal, value: std.json.Value, depth: usize) model.JournalError!std.json.Value {
        if (depth > max_depth) return error.InvalidEvent;
        try walk.spend(1);
        return switch (value) {
            .string => |text| blk: {
                try walk.spend(text.len);
                break :blk if (sensitiveText(text)) .{ .string = placeholder } else value;
            },
            .float => |number| if (std.math.isFinite(number)) value else .null,
            .number_string => |text| blk: {
                try walk.spend(text.len);
                const number = std.fmt.parseFloat(f64, text) catch return error.InvalidEvent;
                break :blk if (std.math.isFinite(number)) value else .null;
            },
            .array => |array| walk.arrayValue(array, depth),
            .object => |object| walk.objectValue(object, depth),
            else => value,
        };
    }

    fn arrayValue(walk: *Traversal, value: std.json.Array, depth: usize) model.JournalError!std.json.Value {
        if (value.items.len == 0) return .{ .array = .init(walk.allocator) };
        if (value.items.len > walk.budget) return error.InvalidEvent;
        if (walk.seen(@intFromPtr(value.items.ptr), depth)) return .{ .string = "[Circular]" };
        var array = try std.json.Array.initCapacity(walk.allocator, value.items.len);
        var before: ?[]const u8 = null;
        for (value.items) |item| {
            const previous = before;
            before = if (item == .string) item.string else null;
            const output: std.json.Value = blk: {
                if (previous) |flag| {
                    if (item == .string and isFlag(flag) and isSensitiveKey(flag) and !tokenCount(flag, item)) {
                        break :blk .{ .string = placeholder };
                    }
                }
                break :blk try walk.visit(item, depth + 1);
            };
            array.appendAssumeCapacity(output);
        }
        return .{ .array = array };
    }

    fn objectValue(walk: *Traversal, value: std.json.ObjectMap, depth: usize) model.JournalError!std.json.Value {
        const keys = value.keys();
        if (keys.len == 0) return .{ .object = .{} };
        if (keys.len > walk.budget) return error.InvalidEvent;
        if (walk.seen(@intFromPtr(keys.ptr), depth)) return .{ .string = "[Circular]" };
        var object: std.json.ObjectMap = .{};
        for (keys, value.values()) |key, item| {
            try walk.spend(key.len +| 1);
            const transformed = if (sensitiveText(key)) placeholder else key;
            const output: std.json.Value = if (isSensitiveKey(key) and !tokenCount(key, item))
                .{ .string = placeholder }
            else
                try walk.visit(item, depth + 1);
            try object.put(walk.allocator, transformed, output);
        }
        return .{ .object = object };
    }
};

fn isFlag(flag: []const u8) bool {
    return flag.len > 1 and flag[0] == '-' and std.mem.indexOfAny(u8, flag, "= \t\r\n") == null;
}

fn applyStructural(
    _: ?*anyopaque,
    allocator: std.mem.Allocator,
    value: std.json.Value,
    budget: usize,
) model.JournalError!std.json.Value {
    var walk: Traversal = .{ .allocator = allocator, .budget = budget };
    return walk.visit(value, 0);
}

test "credential suffixes respect key boundaries and naming" {
    try std.testing.expect(isSensitiveKey("X-API-KEY"));
    try std.testing.expect(isSensitiveKey("user_credentials"));
    try std.testing.expect(isSensitiveKey("connectionString"));
    try std.testing.expect(!isSensitiveKey("idempotencyKey"));
    try std.testing.expect(!isSensitiveKey("monkey"));
}
