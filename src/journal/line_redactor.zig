//! Incremental redaction for streams that can split credentials across lines.
const std = @import("std");
const redaction = @import("redaction.zig");
const nesting = @import("redaction_nesting.zig");
const tokens = @import("redaction_tokens.zig");

const Allocator = std.mem.Allocator;
pub const Error = tokens.Error;
pub const max_held_lines = 256;
pub const max_held_bytes = 64 * 1024;
pub const max_partial_line = 32 * 1024;
pub const omitted_line = "[overlong line omitted]";
const edge = max_partial_line / 2;
const eager_lines = 16;
const output_limit = 256 * 1024;
const probe = "\n'probe'";

pub const Policy = struct {
    context: ?*anyopaque = null,
    /// Additional session-specific rules may see the source and the native
    /// diagnostic projection. Return owned bytes only when text changes.
    redact: ?*const fn (?*anyopaque, Allocator, []const u8, usize) Error!?[]const u8 = null,
};

/// Keep one instance per stream. The allocator owns each emitted block, and
/// callers release the block after emission. A null block has no ready lines.
pub const LineRedactor = struct {
    allocator: Allocator,
    policy: Policy,
    pending: []u8,
    head_len: usize = 0,
    tail_len: usize = 0,
    tail_start: usize = 0,
    overlong: bool = false,
    middle: nesting.Stack(1024) = .{},
    middle_deep: bool = false,
    pem: Pem = .{},
    held: std.ArrayList(u8) = .empty,
    held_lines: usize = 0,
    ask_at: usize = 0,
    held_overlong: bool = false,
    withheld: bool = false,

    pub fn init(allocator: Allocator, policy: Policy) Allocator.Error!LineRedactor {
        return .{ .allocator = allocator, .policy = policy, .pending = try allocator.alloc(u8, max_partial_line) };
    }

    pub fn deinit(reader: *LineRedactor) void {
        reader.allocator.free(reader.pending);
        reader.held.deinit(reader.allocator);
        reader.* = undefined;
    }

    /// Consume more of the current line. No fragment is emitted before line().
    pub fn part(reader: *LineRedactor, text: []const u8) void {
        if (reader.withheld or text.len == 0) return;
        const head_count = @min(edge - reader.head_len, text.len);
        @memcpy(reader.pending[reader.head_len..][0..head_count], text[0..head_count]);
        reader.head_len += head_count;
        const rest = text[head_count..];
        const tail_count = @min(edge - reader.tail_len, rest.len);
        const tail = reader.pending[edge..];
        @memcpy(tail[reader.tail_len..][0..tail_count], rest[0..tail_count]);
        reader.tail_len += tail_count;
        const extra = rest[tail_count..];
        if (extra.len == 0) return;
        reader.overlong = true;
        if (extra.len >= edge) {
            reader.scanDropped(tail[reader.tail_start..]);
            reader.scanDropped(tail[0..reader.tail_start]);
            const dropped = extra.len - edge;
            reader.scanDropped(extra[0..dropped]);
            @memcpy(tail, extra[dropped..]);
            reader.tail_start = 0;
            return;
        }
        const first_count = @min(edge - reader.tail_start, extra.len);
        const first = tail[reader.tail_start..][0..first_count];
        reader.scanDropped(first);
        @memcpy(first, extra[0..first_count]);
        const second = tail[0 .. extra.len - first_count];
        reader.scanDropped(second);
        @memcpy(second, extra[first_count..]);
        reader.tail_start = (reader.tail_start + extra.len) % edge;
    }

    /// Consume the rest of the line, without its newline, and release ready
    /// lines as a single newline-separated block. A refused render withholds
    /// the stream tail. An allocation failure also consumes this line.
    pub fn line(reader: *LineRedactor, rest: []const u8) Error!?[]const u8 {
        if (reader.withheld) return null;
        errdefer {
            reader.withheld = true;
            reader.resetHeld();
            reader.resetPartial();
        }
        reader.part(rest);
        if (reader.overlong and (reader.middle_deep or reader.middle.len != 0 or reader.pem.open)) {
            const marker = if (reader.held_lines == 0) omitted_line else tokens.placeholder ++ "\n" ++ omitted_line;
            reader.withheld = true;
            reader.resetHeld();
            reader.resetPartial();
            return try reader.allocator.dupe(u8, marker);
        }
        const separator: usize = @intFromBool(reader.held_lines != 0);
        const joining: usize = @intFromBool(reader.overlong);
        try reader.held.ensureUnusedCapacity(reader.allocator, separator + reader.head_len + reader.tail_len + joining);
        if (separator != 0) reader.held.appendAssumeCapacity('\n');
        reader.appendPending(&reader.held);
        reader.held_lines += 1;
        reader.held_overlong = reader.held_overlong or reader.overlong;
        reader.resetPartial();

        const bytes = reader.held.items.len + 1;
        if (reader.held_lines <= eager_lines or bytes >= reader.ask_at) {
            if (!try reader.hasOpenValue()) return try reader.release();
            reader.ask_at = bytes + bytes / 2;
        }
        if (reader.held_lines <= max_held_lines and bytes <= max_held_bytes) return null;
        reader.withheld = true;
        return try reader.release();
    }

    pub fn peek(reader: *const LineRedactor) Error!?[]const u8 {
        if (reader.withheld) return try reader.allocator.dupe(u8, tokens.placeholder);
        if (reader.held_overlong) return try reader.allocator.dupe(u8, omitted_line);
        const pending = reader.head_len + reader.tail_len;
        if (reader.held_lines == 0 and pending == 0) return null;
        const separator: usize = @intFromBool(reader.held_lines != 0 and pending != 0);
        var snapshot = try std.ArrayList(u8).initCapacity(reader.allocator, reader.held.items.len + pending + separator);
        defer snapshot.deinit(reader.allocator);
        snapshot.appendSliceAssumeCapacity(reader.held.items);
        if (!reader.overlong) {
            if (separator != 0) snapshot.appendAssumeCapacity('\n');
            reader.appendPending(&snapshot);
        } else if (reader.held_lines == 0) {
            return try reader.allocator.dupe(u8, omitted_line);
        }
        const rendered = try reader.render(snapshot.items);
        if (!reader.overlong) return rendered;
        defer reader.allocator.free(rendered);
        return try std.mem.concat(reader.allocator, u8, &.{ rendered, "\n", omitted_line });
    }

    /// Render remaining data and release the withheld-tail marker when needed.
    pub fn flush(reader: *LineRedactor) Error!?[]const u8 {
        const ready = if (reader.head_len == 0 and reader.tail_len == 0) null else try reader.line("");
        errdefer if (ready) |text| reader.allocator.free(text);
        if (reader.withheld) {
            const result = if (ready) |text|
                try std.mem.concat(reader.allocator, u8, &.{ text, "\n", tokens.placeholder })
            else
                try reader.allocator.dupe(u8, tokens.placeholder);
            reader.withheld = false;
            reader.resetPartial();
            if (ready) |text| reader.allocator.free(text);
            return result;
        }
        if (ready != null) return ready;
        if (reader.held_lines == 0) return null;
        return try reader.release();
    }

    fn appendPending(reader: *const LineRedactor, output: *std.ArrayList(u8)) void {
        output.appendSliceAssumeCapacity(reader.pending[0..reader.head_len]);
        if (reader.overlong) output.appendAssumeCapacity(' ');
        const tail = reader.pending[edge..][0..reader.tail_len];
        output.appendSliceAssumeCapacity(tail[reader.tail_start..]);
        output.appendSliceAssumeCapacity(tail[0..reader.tail_start]);
    }

    fn hasOpenValue(reader: *LineRedactor) Error!bool {
        const before = reader.held.items.len;
        try reader.held.appendSlice(reader.allocator, probe);
        defer reader.held.items.len = before;
        const rendered = reader.protect(reader.held.items, true) catch |err| switch (err) {
            error.RedactionLimitExceeded => return true,
            error.OutOfMemory => return error.OutOfMemory,
        };
        if (rendered) |text| {
            defer reader.allocator.free(text);
            return !std.mem.endsWith(u8, text, probe);
        }
        return false;
    }

    fn release(reader: *LineRedactor) Error![]const u8 {
        const rendered = if (reader.held_overlong)
            try reader.allocator.dupe(u8, omitted_line)
        else
            try reader.render(reader.held.items);
        reader.resetHeld();
        return rendered;
    }

    fn render(reader: *const LineRedactor, input: []const u8) Error![]const u8 {
        const result = reader.protect(input, false) catch |err| switch (err) {
            error.RedactionLimitExceeded => return reader.allocator.dupe(u8, tokens.placeholder),
            error.OutOfMemory => return error.OutOfMemory,
        };
        if (result) |text| {
            if (text.len <= output_limit) return text;
            reader.allocator.free(text);
            return reader.allocator.dupe(u8, tokens.placeholder);
        }
        return reader.allocator.dupe(u8, input);
    }

    fn protect(reader: *const LineRedactor, input: []const u8, probing: bool) Error!?[]const u8 {
        const apply = reader.policy.redact orelse return redaction.redactText(reader.allocator, input, output_limit, .diagnostic);
        var scratch: std.heap.ArenaAllocator = .init(reader.allocator);
        defer scratch.deinit();
        const arena = scratch.allocator();
        const native = try redaction.redactText(arena, input, output_limit, .diagnostic);
        const custom = try apply(reader.policy.context, arena, input, output_limit);
        const before = if (custom) |text| blk: {
            if (text.len > output_limit) return error.RedactionLimitExceeded;
            break :blk (try redaction.redactText(arena, text, output_limit, .diagnostic)) orelse text;
        } else native orelse return null;
        if (native == null or custom == null) return try reader.allocator.dupe(u8, before);
        const other = (try apply(reader.policy.context, arena, native.?, output_limit)) orelse native.?;
        if (other.len > output_limit) return error.RedactionLimitExceeded;
        const after = (try redaction.redactText(arena, other, output_limit, .diagnostic)) orelse other;
        if (std.mem.eql(u8, before, after)) return try reader.allocator.dupe(u8, before);
        // Either ordering can hide a credential while obscuring its context
        // from the other policy. Disagreement withholds the whole block.
        const closed = probing and std.mem.endsWith(u8, before, probe) and std.mem.endsWith(u8, after, probe);
        return try reader.allocator.dupe(u8, if (closed) tokens.placeholder ++ probe else tokens.placeholder);
    }

    fn resetHeld(reader: *LineRedactor) void {
        reader.held.clearRetainingCapacity();
        reader.held_lines = 0;
        reader.ask_at = 0;
        reader.held_overlong = false;
    }

    fn resetPartial(reader: *LineRedactor) void {
        reader.head_len = 0;
        reader.tail_len = 0;
        reader.tail_start = 0;
        reader.overlong = false;
        reader.middle.len = 0;
        reader.middle.slashes = 0;
        reader.middle_deep = false;
        reader.pem = .{};
    }

    fn scanDropped(reader: *LineRedactor, dropped: []const u8) void {
        if (!reader.middle_deep) reader.middle.track(dropped) catch |err| switch (err) {
            error.RedactionLimitExceeded => reader.middle_deep = true,
        };
        reader.pem.track(dropped);
    }
};

const Pem = struct {
    dashes: u3 = 0,
    tag: enum { none, begin, end } = .none,
    matched: usize = 0,
    label: bool = false,
    key_prefix: usize = 0,
    open: bool = false,

    fn track(pem: *Pem, text: []const u8) void {
        for (text) |byte| {
            if (byte == '-') {
                pem.dashes +|= 1;
                pem.tag = .none;
                pem.label = false;
                pem.key_prefix = 0;
                continue;
            }
            if (pem.dashes >= 5) {
                pem.matched = 0;
                pem.tag = switch (byte) {
                    'B' => .begin,
                    'E' => .end,
                    else => .none,
                };
            }
            pem.dashes = 0;
            if (pem.tag != .none) {
                const word: []const u8 = if (pem.tag == .begin) "BEGIN" else "END";
                if (byte == word[pem.matched]) {
                    pem.matched += 1;
                    if (pem.matched == word.len) {
                        if (pem.tag == .begin) pem.label = true else pem.open = false;
                        pem.tag = .none;
                    }
                } else pem.tag = .none;
                continue;
            }
            if (pem.label) {
                const word = "PRIVATE KEY";
                pem.key_prefix = if (byte == word[pem.key_prefix]) pem.key_prefix + 1 else @intFromBool(byte == word[0]);
                if (pem.key_prefix == word.len) {
                    pem.open = true;
                    pem.label = false;
                }
            }
        }
    }
};

test "stream redaction holds multiline values and exposes safe snapshots" {
    const allocator = std.testing.allocator;
    var reader = try LineRedactor.init(allocator, .{});
    defer reader.deinit();
    const operations = [_]struct {
        action: enum { part, line, peek, flush },
        text: []const u8 = "",
        expected: ?[]const u8 = null,
    }{
        .{ .action = .line, .text = "ready", .expected = "ready" },
        .{ .action = .part, .text = "password: 'first synthetic" },
        .{ .action = .peek, .expected = "password: '[REDACTED]" },
        .{ .action = .line },
        .{ .action = .line, .text = "second synthetic" },
        .{ .action = .line, .text = "third synthetic' ready", .expected = "password: '[REDACTED]' ready" },
        .{ .action = .part, .text = "status=ready" },
        .{ .action = .peek, .expected = "status=ready" },
        .{ .action = .flush, .expected = "status=ready" },
        .{ .action = .flush },
        .{ .action = .line, .text = "-----BEGIN RSA PRIVATE KEY-----" },
        .{ .action = .line, .text = "SYNTHETIC PEM BYTES" },
        .{ .action = .peek, .expected = "[REDACTED]" },
        .{ .action = .line, .text = "-----END RSA PRIVATE KEY-----", .expected = "[REDACTED]" },
        .{ .action = .line, .text = "ready", .expected = "ready" },
        .{ .action = .line, .expected = "" },
        .{ .action = .flush },
    };
    for (operations) |operation| {
        const emitted = switch (operation.action) {
            .part => blk: {
                reader.part(operation.text);
                break :blk null;
            },
            .line => try reader.line(operation.text),
            .peek => try reader.peek(),
            .flush => try reader.flush(),
        };
        defer if (emitted) |text| allocator.free(text);
        try std.testing.expectEqual(operation.expected != null, emitted != null);
        if (operation.expected) |expected| try std.testing.expectEqualStrings(expected, emitted.?);
    }
}

test "stream redaction omits long safe lines and withholds risky tails across chunks" {
    const allocator = std.testing.allocator;
    var reader = try LineRedactor.init(allocator, .{});
    defer reader.deinit();
    const block: [edge + 4]u8 = @splat('a');

    reader.part(&block);
    reader.part(&block);
    const pending = (try reader.peek()).?;
    defer allocator.free(pending);
    try std.testing.expectEqualStrings(omitted_line, pending);
    const safe = (try reader.line("")).?;
    defer allocator.free(safe);
    try std.testing.expectEqualStrings(omitted_line, safe);
    const next = (try reader.line("ready")).?;
    defer allocator.free(next);
    try std.testing.expectEqualStrings("ready", next);

    reader.part(block[0..edge]);
    reader.part("[");
    reader.part(&block);
    const bracket = (try reader.line("")).?;
    defer allocator.free(bracket);
    try std.testing.expectEqualStrings(omitted_line, bracket);
    try std.testing.expectEqual(null, try reader.line("synthetic tail"));
    const peeked = (try reader.peek()).?;
    defer allocator.free(peeked);
    try std.testing.expectEqualStrings(tokens.placeholder, peeked);
    const withheld = (try reader.flush()).?;
    defer allocator.free(withheld);
    try std.testing.expectEqualStrings(tokens.placeholder, withheld);

    try std.testing.expectEqual(null, try reader.line("password: 'synthetic opener"));
    reader.part(block[0..edge]);
    reader.part("-----BE");
    reader.part("GIN RSA PRIVATE KEY-----");
    reader.part(&block);
    const preview = (try reader.peek()).?;
    defer allocator.free(preview);
    try std.testing.expectEqualStrings("password: '[REDACTED]\n" ++ omitted_line, preview);
    const pem = (try reader.line("")).?;
    defer allocator.free(pem);
    try std.testing.expectEqualStrings(tokens.placeholder ++ "\n" ++ omitted_line, pem);
    try std.testing.expectEqual(null, try reader.line("synthetic tail"));
    const marker = (try reader.flush()).?;
    defer allocator.free(marker);
    try std.testing.expectEqualStrings(tokens.placeholder, marker);
}

test "stream redaction caps the held line count and emits one tail marker" {
    const allocator = std.testing.allocator;
    var reader = try LineRedactor.init(allocator, .{});
    defer reader.deinit();
    try std.testing.expectEqual(null, try reader.line("password: '"));
    for (1..max_held_lines) |_| try std.testing.expectEqual(null, try reader.line("synthetic"));
    const first = (try reader.line("synthetic")).?;
    defer allocator.free(first);
    try std.testing.expectEqualStrings("password: '[REDACTED]", first);
    try std.testing.expectEqual(null, try reader.line("withheld synthetic"));
    const end = (try reader.flush()).?;
    defer allocator.free(end);
    try std.testing.expectEqualStrings(tokens.placeholder, end);
    try std.testing.expectEqual(null, try reader.flush());
}

test "stream redaction reads injected session rules while a line is held" {
    const Session = struct {
        secret: []const u8,
        fn protect(context: ?*anyopaque, allocator: Allocator, text: []const u8, limit: usize) Error!?[]const u8 {
            const session: *const @This() = @ptrCast(@alignCast(context orelse return error.RedactionLimitExceeded));
            if (std.mem.indexOf(u8, text, session.secret) == null) return null;
            const result = try std.mem.replaceOwned(u8, allocator, text, session.secret, tokens.placeholder);
            errdefer allocator.free(result);
            if (result.len > limit) return error.RedactionLimitExceeded;
            return result;
        }
    };
    const allocator = std.testing.allocator;
    var session: Session = .{ .secret = "first-session-value" };
    var reader = try LineRedactor.init(allocator, .{ .context = &session, .redact = Session.protect });
    defer reader.deinit();
    reader.part("rotated-session-value password='synthetic' ");
    session.secret = "rotated-session-value";
    const emitted = (try reader.line("ready")).?;
    defer allocator.free(emitted);
    try std.testing.expectEqualStrings("[REDACTED] password='[REDACTED]' ready", emitted);
}
