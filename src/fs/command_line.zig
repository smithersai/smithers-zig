//! Shell-independent parsing for the file-route command surface.
const std = @import("std");
const Allocator = std.mem.Allocator;
const Json = std.json.Value;

pub const max_command_bytes = 64 * 1024;
pub const max_tokens = 4096;
pub const max_token_length = 16384;
pub const Error = Allocator.Error || error{ ParseFailed, ResourceLimit };

pub fn lex(allocator: Allocator, command: []const u8) Error![][]const u8 {
    if (command.len > max_command_bytes) return error.ResourceLimit;
    const view = std.unicode.Utf8View.init(command) catch return error.ResourceLimit;
    var cursor = view.iterator();
    var tokens: std.ArrayList([]const u8) = .empty;
    defer tokens.deinit(allocator);
    errdefer for (tokens.items) |token| allocator.free(token);
    var current: std.ArrayList(u8) = .empty;
    defer current.deinit(allocator);
    var quote: enum { none, single, double } = .none;
    var started = false;
    var escaping = false;
    while (cursor.nextCodepointSlice()) |bytes| {
        const point = std.unicode.utf8Decode(bytes) catch return error.ResourceLimit;
        if (point == 0) return error.ParseFailed;
        if (quote == .single) {
            if (point == '\'') quote = .none else try current.appendSlice(allocator, bytes);
            continue;
        }
        if (escaping) {
            try current.appendSlice(allocator, bytes);
            escaping = false;
            continue;
        }
        if (point == '\\') {
            escaping = true;
            started = true;
            continue;
        }
        if (quote == .double) {
            if (point == '"') quote = .none else try current.appendSlice(allocator, bytes);
            continue;
        }
        switch (point) {
            '\'' => {
                quote = .single;
                started = true;
            },
            '"' => {
                quote = .double;
                started = true;
            },
            else => {
                if (isSpace(point)) {
                    if (started) {
                        try pushToken(allocator, &tokens, current.items);
                        current.clearRetainingCapacity();
                        started = false;
                    }
                } else {
                    try current.appendSlice(allocator, bytes);
                    started = true;
                }
            },
        }
    }
    if (escaping) try current.append(allocator, '\\');
    if (quote != .none) return error.ParseFailed;
    if (started) try pushToken(allocator, &tokens, current.items);
    return tokens.toOwnedSlice(allocator);
}

fn pushToken(allocator: Allocator, tokens: *std.ArrayList([]const u8), bytes: []const u8) Error!void {
    if (tokens.items.len == max_tokens or (utf16Length(bytes) orelse return error.ParseFailed) > max_token_length)
        return error.ResourceLimit;
    const token = try allocator.dupe(u8, bytes);
    errdefer allocator.free(token);
    try tokens.append(allocator, token);
}

pub fn validateTokens(tokens: []const []const u8) Error!void {
    if (tokens.len > max_tokens) return error.ResourceLimit;
    for (tokens) |text| {
        if (std.mem.findScalar(u8, text, 0) != null) return error.ParseFailed;
        if ((utf16Length(text) orelse return error.ParseFailed) > max_token_length) return error.ResourceLimit;
    }
}

pub fn utf16Length(text: []const u8) ?usize {
    const view = std.unicode.Utf8View.init(text) catch return null;
    var cursor = view.iterator();
    var length: usize = 0;
    while (cursor.nextCodepoint()) |point| length += if (point > 0xffff) @as(usize, 2) else 1;
    return length;
}

fn isSpace(point: u21) bool {
    return switch (point) {
        0x09...0x0d, 0x20, 0xa0, 0x1680, 0x2000...0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff => true,
        else => false,
    };
}

/// The argv and its text must remain live for the returned tokens.
pub fn splitName(allocator: Allocator, argv: []const []const u8) Error![]const []const u8 {
    if (argv.len == 0) return argv;
    const first = argv[0];
    if (std.mem.startsWith(u8, first, "-")) return argv;
    const slashes = std.mem.count(u8, first, "/");
    if (slashes == 0) return argv;
    if (slashes > max_tokens -| argv.len) return error.ResourceLimit;
    const result = try allocator.alloc([]const u8, argv.len + slashes);
    var segments = std.mem.splitScalar(u8, first, '/');
    var at: usize = 0;
    while (segments.next()) |segment| : (at += 1) result[at] = segment;
    @memcpy(result[at..], argv[1..]);
    return result;
}

pub const ParsedFlags = struct {
    args: []const []const u8,
    options: std.json.ObjectMap,
};

/// The allocator owns the result containers, typically with the invocation's arena.
/// Argument and option strings borrow the input token storage.
pub fn parseFlags(allocator: Allocator, input: []const []const u8, boolean_names: []const []const u8) Error!ParsedFlags {
    try validateTokens(input);
    var positionals: std.ArrayList([]const u8) = .empty;
    defer positionals.deinit(allocator);
    var options: std.json.ObjectMap = .empty;
    errdefer {
        for (options.values()) |*entry| if (entry.* == .array) {
            entry.array.deinit();
        };
        options.deinit(allocator);
    }
    var ended = false;
    var at: usize = 0;
    while (at < input.len) : (at += 1) {
        const token = input[at];
        if (ended or !std.mem.startsWith(u8, token, "--")) {
            try positionals.append(allocator, token);
            continue;
        }
        if (token.len == 2) {
            ended = true;
            continue;
        }
        const flag = token[2..];
        if (std.mem.findScalar(u8, flag, '=')) |equals| {
            try appendFlag(allocator, &options, flag[0..equals], .{ .string = flag[equals + 1 ..] });
            continue;
        }
        if (std.mem.startsWith(u8, flag, "no-")) {
            try appendFlag(allocator, &options, flag[3..], .{ .bool = false });
            continue;
        }
        if (at + 1 < input.len and !std.mem.startsWith(u8, input[at + 1], "--") and !contains(boolean_names, flag)) {
            at += 1;
            try appendFlag(allocator, &options, flag, .{ .string = input[at] });
            continue;
        }
        try appendFlag(allocator, &options, flag, .{ .bool = true });
    }
    return .{ .args = try positionals.toOwnedSlice(allocator), .options = options };
}

fn contains(names: []const []const u8, name: []const u8) bool {
    for (names) |candidate| if (std.mem.eql(u8, candidate, name)) return true;
    return false;
}

fn appendFlag(allocator: Allocator, options: *std.json.ObjectMap, name: []const u8, value: Json) Error!void {
    if (!validFlag(name)) return error.ParseFailed;
    const slot = try options.getOrPut(allocator, name);
    if (!slot.found_existing) {
        slot.value_ptr.* = value;
        return;
    }
    if (slot.value_ptr.* == .array) return slot.value_ptr.array.append(value);
    var many = try std.json.Array.initCapacity(allocator, 2);
    many.appendAssumeCapacity(slot.value_ptr.*);
    many.appendAssumeCapacity(value);
    slot.value_ptr.* = .{ .array = many };
}

fn validFlag(name: []const u8) bool {
    if (name.len == 0 or name.len > 128 or !std.ascii.isAlphabetic(name[0])) return false;
    if (contains(&.{ "__proto__", "constructor", "prototype" }, name)) return false;
    for (name[1..]) |byte| if (!std.ascii.isAlphanumeric(byte) and byte != '-') return false;
    return true;
}

test "lexer preserves empty quotes, shell expressions, literal Windows paths and terminal backslashes" {
    const allocator = std.testing.allocator;
    const tokens = try lex(allocator, "run target '' '$HOME' 'C:\\test' \"a\\\"b\" tail\\");
    defer allocator.free(tokens);
    defer for (tokens) |token| allocator.free(token);
    try std.testing.expectEqualDeep(&[_][]const u8{ "run", "target", "", "$HOME", "C:\\test", "a\"b", "tail\\" }, tokens);
    try std.testing.expectError(error.ParseFailed, lex(allocator, "run 'open"));
}

test "flags preserve duplicate values and boolean operands remain positional" {
    const allocator = std.testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const parsed = try parseFlags(arena.allocator(), &.{ "--force", "prod", "--value", "first", "--value=second", "--no-force", "--", "--later" }, &.{"force"});
    try std.testing.expectEqualDeep(&[_][]const u8{ "prod", "--later" }, parsed.args);
    const force = parsed.options.get("force").?.array.items;
    try std.testing.expect(force[0].bool);
    try std.testing.expect(!force[1].bool);
    try std.testing.expectEqualStrings("second", parsed.options.get("value").?.array.items[1].string);
    try std.testing.expectError(error.ParseFailed, parseFlags(arena.allocator(), &.{"--constructor=x"}, &.{}));
}
