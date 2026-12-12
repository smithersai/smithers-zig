//! Provider reset windows and their bounded diagnostic source paths.
const std = @import("std");
const calendar = @import("../triggers/calendar.zig");
const endpoint = @import("endpoint.zig");
const framing = @import("framing.zig");
const object_order = @import("../bounded_json/object_order.zig");
const route = @import("route.zig");
const retry = @import("retry.zig");
const rpc_json = @import("../rpc/json.zig");
const Json = std.json.Value;

pub const max_body_bytes = 65_536;
const max_decoded_bytes = 3 * max_body_bytes;
const max_depth = 12;
const max_headers = 256;

/// Inline ownership keeps provider diagnostics valid after closing the response.
pub const Source = struct {
    bytes: [384]u8,
    len: u16,

    pub fn text(source: *const Source) []const u8 {
        return source.bytes[0..source.len];
    }

    fn header(name: []const u8) ?Source {
        if (!safePart(name) or name.len > 384) return null;
        var result: Source = .{ .bytes = undefined, .len = @intCast(name.len) };
        _ = std.ascii.lowerString(result.bytes[0..result.len], name);
        return result;
    }
};

pub const Reset = struct {
    at: f64,
    retry_after: ?f64 = null,
    source: ?Source = null,
};

const Relevance = enum { retry, exhausted, unqualified };
const Choice = struct {
    counts: [3]usize = @splat(0),
    best: [3]?Reset = @splat(null),

    fn accepts(choice: *Choice, relevance: Relevance, at: f64) bool {
        const i = @backingInt(relevance);
        choice.counts[i] += 1;
        if (!std.math.isFinite(at)) return false;
        return if (choice.best[i]) |best| at < best.at else true;
    }

    fn put(choice: *Choice, relevance: Relevance, at: f64, source: ?Source) void {
        choice.best[@backingInt(relevance)] = .{ .at = at, .source = source };
    }

    fn select(choice: *const Choice) ?Reset {
        if (choice.counts[0] != 0) return choice.best[0];
        if (choice.counts[1] != 0) return choice.best[1];
        return if (choice.counts[2] == 1) choice.best[2] else null;
    }
};

const Segment = union(enum) { name: []const u8, index: usize };
const Path = [max_depth + 1]Segment;

pub fn fromResponse(allocator: std.mem.Allocator, headers: []const route.Header, body: []const u8, epoch_ms: i64) std.mem.Allocator.Error!?Reset {
    const bounded = headers[0..@min(headers.len, max_headers)];
    const now: f64 = @floatFromInt(epoch_ms);
    if (retryAfter(bounded, now)) |reset| return reset;
    var choice: Choice = .{};
    headerCandidates(bounded, now, &choice);
    if (try parseBody(allocator, body)) |document| {
        defer document.deinit();
        var path: Path = undefined;
        try bodyCandidates(allocator, document.value, now, &path, 0, &choice);
    }
    return choice.select();
}

fn parseBody(allocator: std.mem.Allocator, text: []const u8) std.mem.Allocator.Error!?std.json.Parsed(Json) {
    if (text.len == 0 or text.len > max_decoded_bytes) return null;
    // Validate structure before the dynamic parser walks it. The reset walk
    // uses a separate, smaller depth limit so shallow fields can still win.
    rpc_json.preflight(allocator, text, .{ .max_frame = max_decoded_bytes, .max_depth = 128, .max_tokens = max_body_bytes, .finite_numbers = false }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return null,
    };
    return std.json.parseFromSlice(Json, allocator, text, .{ .duplicate_field_behavior = .use_last }) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => null,
    };
}

fn retryAfter(headers: []const route.Header, now: f64) ?Reset {
    if (lastHeader(headers, "retry-after-ms")) |raw| if (finiteNonNegative(raw)) |delay|
        return .{ .at = now + delay, .retry_after = delay, .source = Source.header("retry-after-ms") };
    const raw = lastHeader(headers, "retry-after") orelse return null;
    if (finiteNonNegative(raw)) |seconds| {
        const delay = seconds * 1000;
        return .{ .at = now + delay, .retry_after = delay, .source = Source.header("retry-after") };
    }
    const at = date(raw) orelse return null;
    return .{ .at = at, .retry_after = @max(0, at - now), .source = Source.header("retry-after") };
}

fn lastHeader(headers: []const route.Header, name: []const u8) ?[]const u8 {
    var i = headers.len;
    while (i != 0) {
        i -= 1;
        if (std.ascii.eqlIgnoreCase(headers[i].name, name)) return headers[i].value;
    }
    return null;
}

const HeaderKind = enum { reset, remaining };

fn resource(name: []const u8, kind: HeaderKind) ?[]const u8 {
    const openai = switch (kind) {
        .reset => "x-ratelimit-reset-",
        .remaining => "x-ratelimit-remaining-",
    };
    if (name.len > openai.len and std.ascii.startsWithIgnoreCase(name, openai)) return name[openai.len..];
    const prefix = "anthropic-ratelimit-";
    const suffix = switch (kind) {
        .reset => "-reset",
        .remaining => "-remaining",
    };
    if (name.len <= prefix.len + suffix.len or !std.ascii.startsWithIgnoreCase(name, prefix) or !std.ascii.endsWithIgnoreCase(name, suffix)) return null;
    return name[prefix.len .. name.len - suffix.len];
}

pub fn isWindowHeader(name: []const u8) bool {
    return resource(name, .reset) != null or resource(name, .remaining) != null;
}

fn headerCandidates(headers: []const route.Header, now: f64, choice: *Choice) void {
    for (headers, 0..) |candidate, i| {
        const name = resource(candidate.name, .reset) orelse continue;
        if (lastHeader(headers[0..i], candidate.name) != null) continue;
        const raw = lastHeader(headers[i..], candidate.name) orelse continue;
        const at = timestamp(.{ .string = raw }, now) orelse continue;
        var remaining: ?f64 = null;
        for (headers, 0..) |window, j| {
            const target = resource(window.name, .remaining) orelse continue;
            if (!std.ascii.eqlIgnoreCase(name, target) or lastHeader(headers[0..j], window.name) != null) continue;
            const amount = lastHeader(headers[j..], window.name) orelse continue;
            if (finiteNonNegative(amount)) |value| remaining = value;
        }
        if (remaining) |value| if (value > 0) continue;
        const relevance: Relevance = if (remaining != null) .exhausted else .unqualified;
        if (choice.accepts(relevance, at)) choice.put(relevance, at, Source.header(candidate.name));
    }
}

fn bodyCandidates(allocator: std.mem.Allocator, value: Json, now: f64, path: *Path, depth: usize, choice: *Choice) std.mem.Allocator.Error!void {
    if (depth > max_depth) return;
    switch (value) {
        .array => |array| for (array.items, 0..) |child, index| {
            path[depth] = .{ .index = index };
            try bodyCandidates(allocator, child, now, path, depth + 1, choice);
        },
        .object => |object| {
            var has_remaining = false;
            var exhausted = false;
            for (object.keys(), object.values()) |name, child| {
                if (!isRemaining(name)) continue;
                const amount = remainingNumber(child) orelse continue;
                has_remaining = true;
                if (amount == 0) exhausted = true;
            }
            const order = try object_order.indices(allocator, object.keys());
            defer if (order) |indices| allocator.free(indices);
            for (0..object.count()) |n| {
                const i = if (order) |indices| indices[n] else n;
                const name = object.keys()[i];
                const child = object.values()[i];
                path[depth] = .{ .name = name };
                const candidate: ?struct { at: f64, relevance: Relevance } = candidate: {
                    if (isInstant(name) and (!has_remaining or exhausted)) {
                        const at = timestamp(child, now) orelse break :candidate null;
                        break :candidate .{ .at = at, .relevance = if (has_remaining) .exhausted else .unqualified };
                    }
                    const scale = delayScale(name) orelse break :candidate null;
                    const number = nonNegative(child) orelse break :candidate null;
                    break :candidate .{ .at = now + number * scale, .relevance = .retry };
                };
                if (candidate) |mark| {
                    if (choice.accepts(mark.relevance, mark.at)) choice.put(mark.relevance, mark.at, bodySource(path[0 .. depth + 1]));
                }
                try bodyCandidates(allocator, child, now, path, depth + 1, choice);
            }
        },
        else => {},
    }
}

fn bodySource(segments: []const Segment) ?Source {
    var result: Source = .{ .bytes = undefined, .len = 0 };
    var writer = std.Io.Writer.fixed(&result.bytes);
    writer.writeAll("body") catch return null;
    for (segments) |segment| switch (segment) {
        .name => |name| {
            if (!safePart(name)) return null;
            writer.writeByte('.') catch return null;
            writer.writeAll(name) catch return null;
        },
        .index => |index| writer.print("[{d}]", .{index}) catch return null,
    };
    result.len = @intCast(writer.end);
    return result;
}

fn safePart(name: []const u8) bool {
    if (endpoint.isCredentialName(name)) return false;
    for (name) |byte| if (!std.ascii.isAlphanumeric(byte) and byte != '-' and byte != '_') return false;
    return name.len != 0;
}

fn isRemaining(name: []const u8) bool {
    const suffix = "remaining";
    if (!std.ascii.endsWithIgnoreCase(name, suffix)) return false;
    return name.len == suffix.len or separator(name[name.len - suffix.len - 1]);
}

fn separator(byte: u8) bool {
    return byte == '-' or byte == '_';
}

fn matches(name: []const u8, tokens: []const []const u8) bool {
    var rest = name;
    for (tokens, 0..) |token, i| {
        if (i != 0 and rest.len != 0 and separator(rest[0])) rest = rest[1..];
        if (!std.ascii.startsWithIgnoreCase(rest, token)) return false;
        rest = rest[token.len..];
    }
    return rest.len == 0;
}

fn isInstant(name: []const u8) bool {
    for ([_][]const []const u8{
        &.{"reset"},            &.{ "reset", "at" },          &.{ "resets", "at" },           &.{ "reset", "time" },
        &.{ "quota", "reset" }, &.{ "quota", "reset", "at" }, &.{ "rate", "limit", "reset" }, &.{ "rate", "limit", "reset", "at" },
    }) |tokens| if (matches(name, tokens)) return true;
    return false;
}

fn delayScale(name: []const u8) ?f64 {
    if (matches(name, &.{ "retry", "after", "ms" }) or matches(name, &.{ "reset", "after", "ms" })) return 1;
    if (matches(name, &.{ "retry", "after" }) or matches(name, &.{ "reset", "after" }) or
        matches(name, &.{ "reset", "in", "seconds" }) or matches(name, &.{ "resets", "in", "seconds" })) return 1000;
    return null;
}

fn remainingNumber(value: Json) ?f64 {
    // String() joins a singleton array without adding a separator.
    var item = value;
    while (item == .array and item.array.items.len == 1) item = item.array.items[0];
    return nonNegative(item);
}

fn nonNegative(value: Json) ?f64 {
    return switch (value) {
        .integer => |number| @max(0, @as(f64, @floatFromInt(number))),
        .float => |number| if (std.math.isFinite(number)) @max(0, number) else null,
        .string, .number_string => |raw| finiteNonNegative(raw),
        else => null,
    };
}

fn finiteNonNegative(raw: []const u8) ?f64 {
    const text = framing.trimWhitespace(raw);
    if (text.len == 0) return null;
    if (text.len > 2 and text[0] == '0') {
        const base: u8 = switch (std.ascii.toLower(text[1])) {
            'x' => 16,
            'b' => 2,
            'o' => 8,
            else => 0,
        };
        if (base != 0) {
            var result: f64 = 0;
            for (text[2..]) |byte| {
                const digit = std.fmt.charToDigit(byte, base) catch return null;
                result = result * @as(f64, @floatFromInt(base)) + @as(f64, @floatFromInt(digit));
            }
            return if (std.math.isFinite(result)) result else null;
        }
    }
    for (text) |byte| switch (byte) {
        '0'...'9', '+', '-', '.', 'e', 'E' => {},
        else => return null,
    };
    const number = std.fmt.parseFloat(f64, text) catch return null;
    return if (std.math.isFinite(number)) @max(0, number) else null;
}

fn timestamp(value: Json, now: f64) ?f64 {
    if (value == .string) if (duration(value.string)) |delay| return now + delay;
    if (nonNegative(value)) |number| {
        if (number >= 1_000_000_000_000) return number;
        if (number >= 1_000_000_000) return number * 1000;
        return now + number * 1000;
    }
    return if (value == .string) date(value.string) else null;
}

fn date(raw: []const u8) ?f64 {
    const text = framing.trimWhitespace(raw);
    if (calendar.parseIso(text)) |at| return @floatFromInt(at);
    if (retry.httpDate(text)) |at| return @floatFromInt(at);
    return null;
}

fn duration(raw: []const u8) ?f64 {
    const text = framing.trimWhitespace(raw);
    if (text.len == 0) return null;
    var at: usize = 0;
    var total: f64 = 0;
    while (at < text.len) {
        const start = at;
        while (at < text.len and std.ascii.isDigit(text[at])) : (at += 1) {}
        if (at == start or at == text.len) return null;
        if (text[at] == '.') {
            at += 1;
            const fraction = at;
            while (at < text.len and std.ascii.isDigit(text[at])) : (at += 1) {}
            if (at == fraction or at == text.len) return null;
        }
        const number = finiteNonNegative(text[start..at]) orelse return null;
        const unit = std.ascii.toLower(text[at]);
        at += 1;
        const scale: f64 = switch (unit) {
            'm' => if (at < text.len and std.ascii.toLower(text[at]) == 's') ms: {
                at += 1;
                break :ms 1;
            } else 60_000,
            's' => 1000,
            'h' => 3_600_000,
            'd' => 86_400_000,
            else => return null,
        };
        total += number * scale;
    }
    return if (std.math.isFinite(total)) total else null;
}

test "provider headers select only exhausted windows and authoritative Retry-After wins" {
    const allocator = std.testing.allocator;
    const now = 1_700_000_000_000;
    const windows: []const route.Header = &.{
        .{ .name = "X-Ratelimit-Remaining-Tokens", .value = "1" },
        .{ .name = "x-ratelimit-reset-tokens", .value = "1s" },
        .{ .name = "anthropic-ratelimit-requests-remaining", .value = "0" },
        .{ .name = "anthropic-ratelimit-requests-reset", .value = "2023-11-14T22:13:50.000Z" },
    };
    const window = (try fromResponse(allocator, windows, "{}", now)).?;
    try std.testing.expectEqual(@as(f64, now + 30_000), window.at);
    try std.testing.expectEqual(null, window.retry_after);
    try std.testing.expectEqualStrings("anthropic-ratelimit-requests-reset", window.source.?.text());
    const ambiguous = try fromResponse(allocator, &.{
        .{ .name = "x-ratelimit-reset-tokens", .value = "1s" },
        .{ .name = "x-ratelimit-reset-requests", .value = "30s" },
    }, "{}", now);
    try std.testing.expectEqual(null, ambiguous);
    const override = (try fromResponse(allocator, &.{
        .{ .name = "retry-after-ms", .value = "5" },
        .{ .name = "Retry-After", .value = "123" },
        .{ .name = "RETRY-AFTER-MS", .value = "2.5" },
    }, "{\"retry_after\":0}", now)).?;
    try std.testing.expectEqual(@as(f64, now + 2.5), override.at);
    try std.testing.expectEqual(2.5, override.retry_after.?);
    try std.testing.expectEqualStrings("retry-after-ms", override.source.?.text());
}

test "explicit body delays precede exhausted windows and preserve an array source path" {
    const allocator = std.testing.allocator;
    const now = 1_700_000_000_000;
    const headers: []const route.Header = &.{
        .{ .name = "x-ratelimit-remaining-requests", .value = "0" },
        .{ .name = "x-ratelimit-reset-requests", .value = "1s" },
    };
    const reset = (try fromResponse(allocator, headers,
        \\{"retry_after":9,"limits":[{"retry_after_ms":1500.25},{"retry_after_ms":null}]}
    , now)).?;
    try std.testing.expectEqual(@as(f64, now + 1500.25), reset.at);
    try std.testing.expectEqualStrings("body.limits[0].retry_after_ms", reset.source.?.text());
    const partial = (try fromResponse(allocator, headers,
        \\{"retry_after":4
    , now)).?;
    try std.testing.expectEqualStrings("x-ratelimit-reset-requests", partial.source.?.text());
    const shadowed = (try fromResponse(allocator, headers,
        \\{"retry_after":4,"retry_after":2}
    , now)).?;
    try std.testing.expectEqual(@as(f64, now + 2000), shadowed.at);
    const numbered = (try fromResponse(allocator, &.{}, "{\"9\":{\"retry_after\":2},\"1\":{\"retry_after\":2}}", now)).?;
    try std.testing.expectEqualStrings("body.1.retry_after", numbered.source.?.text());
    const overflow = (try fromResponse(allocator, &.{}, "{\"retry_after\":1e400,\"reset_at\":\"1s\"}", now)).?;
    try std.testing.expectEqual(@as(f64, now + 1000), overflow.at);
    const unicode = (try fromResponse(allocator, &.{}, "{\"bad\":\"\xef\xbf\xbd\",\"retry_after_ms\":\"\xc2\xa0" ++ "1.25\xc2\xa0\"}", now)).?;
    try std.testing.expectEqual(@as(f64, now + 1.25), unicode.at);
}

test "body reset metadata understands permitted field names, absolute epochs, and compound durations" {
    const now = 1_700_000_000_000;
    const fixtures = [_]struct { value: []const u8, at: ?f64 }{
        .{ .value = "1700000060", .at = now + 60_000 },
        .{ .value = "1700000060000", .at = now + 60_000 },
        .{ .value = "\"1700000060\"", .at = now + 60_000 },
        .{ .value = "\"1d1h1m1s1ms\"", .at = now + 90_061_001 },
        .{ .value = "\"1m30S\"", .at = now + 90_000 },
        .{ .value = "\"1.25s\"", .at = now + 1250 },
        .{ .value = "\"1sX2m\"", .at = null },
        .{ .value = "\"\"", .at = null },
        .{ .value = "true", .at = null },
        .{ .value = "{}", .at = null },
    };
    const allocator = std.testing.allocator;
    for (fixtures) |fixture| {
        const body = try std.fmt.allocPrint(allocator, "{{\"quota_reset_at\":{s}}}", .{fixture.value});
        defer allocator.free(body);
        const actual = try fromResponse(allocator, &.{}, body, now);
        try std.testing.expectEqual(fixture.at, if (actual) |value| value.at else null);
    }
    const available = try fromResponse(allocator, &.{}, "{\"rate_limit\":{\"remaining\":5,\"reset\":30}}", now);
    try std.testing.expectEqual(null, available);
    const reset = (try fromResponse(allocator, &.{}, "{\"error\":{\"resets_in_seconds\":1234}}", now)).?;
    try std.testing.expectEqual(@as(f64, now + 1_234_000), reset.at);
    try std.testing.expectEqualStrings("body.error.resets_in_seconds", reset.source.?.text());
}

test "deep reset candidates and sensitive source paths stay outside admitted metadata" {
    const allocator = std.testing.allocator;
    const now = 1_700_000_000_000;
    var deep: std.ArrayList(u8) = .empty;
    defer deep.deinit(allocator);
    for (0..13) |_| try deep.appendSlice(allocator, "{\"nested\":");
    try deep.appendSlice(allocator, "{\"reset_after\":1}");
    for (0..13) |_| try deep.append(allocator, '}');
    try std.testing.expectEqual(null, try fromResponse(allocator, &.{}, deep.items, now));
    const hidden = (try fromResponse(allocator, &.{}, "{\"private_key\":{\"retry_after\":2}}", now)).?;
    try std.testing.expectEqual(@as(f64, now + 2000), hidden.at);
    try std.testing.expectEqual(null, hidden.source);
}
