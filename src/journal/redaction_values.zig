//! Contextual credentials in inspected values, assignments and header text.
const std = @import("std");
const arguments = @import("redaction_arguments.zig");
const tokens = @import("redaction_tokens.zig");

const Allocator = std.mem.Allocator;
const KeyCheck = *const fn ([]const u8) bool;
const Kind = enum { credential, cookie_session, header, header_pair };
const Match = struct { name: []const u8, value: usize, delimiter: ?u8 };
const Extent = struct { end: usize, closed: bool = false };
const Open = struct { close: u8, depth: ?usize = null, string: ?usize = null };
const max_nesting = 256;
const container_window = 4096;

pub fn rewrite(
    allocator: Allocator,
    text: []const u8,
    budget: usize,
    mode: tokens.Mode,
    credentialKey: KeyCheck,
) tokens.Error!?[]const u8 {
    var owned: ?[]const u8 = null;
    errdefer if (owned) |old| allocator.free(old);
    for ([_]Kind{ .credential, .cookie_session, .header, .header_pair }) |kind| {
        var scanner: Scanner = .{
            .text = owned orelse text,
            .kind = kind,
            .mode = mode,
            .credential = credentialKey,
            .remaining = text.len *| 4,
        };
        if (try scanner.rewrite(allocator, budget)) |result| {
            if (owned) |old| allocator.free(old);
            owned = result;
        }
    }
    return owned;
}

const Scanner = struct {
    text: []const u8,
    kind: Kind,
    mode: tokens.Mode,
    credential: KeyCheck,
    remaining: usize,
    stack: [max_nesting]Open = undefined,
    depth: usize = 0,
    tracked: usize = 0,
    line: Range = .{},
    angle: Range = .{},
    next_quoted: Range = .{},
    next_name: Range = .{},

    fn rewrite(scanner: *Scanner, allocator: Allocator, budget: usize) tokens.Error!?[]const u8 {
        const text = scanner.text;
        if (std.mem.indexOfAny(u8, text, ":=, \t\r\n") == null) return null;
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(allocator);
        var cursor: usize = 0;
        var copied: usize = 0;
        while (cursor < text.len) {
            const start = cursor;
            const name = scanner.nameAt(start, scanner.kind, scanner.mode) orelse {
                cursor = if (scanner.kind != .cookie_session and nameByte(text[start])) takeName(text, start) else start + 1;
                continue;
            };
            cursor = name.value;
            if (name.value == text.len) break;
            if (scanner.kind == .credential and (!scanner.credential(name.name) or
                arguments.numericTokenCount(name.name, text[name.value..]))) continue;
            if (scanner.kind == .credential or scanner.kind == .header) try scanner.track(name.value);
            if (scanner.functionKey(name)) continue;
            const prefix = slashEnd(text, name.value);
            const quotation = prefix < text.len and quote(text[prefix]);
            const extent = switch (scanner.kind) {
                .cookie_session => cookieValue(text, name.value),
                .header_pair => extentOfQuote(text, prefix, prefix - name.value, 2 * (prefix - name.value + 1), text.len),
                .credential, .header => if (quotation) scanner.quotedValue(name.value, prefix) else try scanner.bareValue(name.value),
            };
            if (extent.end == name.value) continue;
            const escapes = if (quotation and scanner.kind != .cookie_session) prefix - name.value else 0;
            const preserve = quotation and scanner.kind != .cookie_session;
            const content_start = if (preserve) prefix + 1 else name.value;
            const content_end = if (preserve and extent.closed) extent.end -| (escapes + 1) else extent.end;
            if (scanner.keepValue(name, text[content_start..@max(content_start, content_end)], quotation)) {
                cursor = extent.end;
                continue;
            }
            try append(&out, allocator, budget, text[copied..content_start]);
            try append(&out, allocator, budget, tokens.placeholder);
            if (preserve and extent.closed) {
                try append(&out, allocator, budget, text[name.value..prefix]);
                try append(&out, allocator, budget, text[prefix..][0..1]);
            }
            copied = extent.end;
            scanner.tracked = copied;
            cursor = copied;
        }
        if (copied == 0) return null;
        try append(&out, allocator, budget, text[copied..]);
        return try out.toOwnedSlice(allocator);
    }

    fn keepValue(scanner: *Scanner, name: Match, content: []const u8, quotation: bool) bool {
        if (std.mem.eql(u8, content, tokens.placeholder)) return true;
        const head = scanner.text[name.value..];
        if (scanner.kind == .cookie_session and std.mem.startsWith(u8, head, tokens.placeholder)) return true;
        if (quotation) return false;
        if (scanner.mode == .durable and std.mem.startsWith(u8, head, tokens.placeholder) and
            whitespaceAt(head, tokens.placeholder.len) > tokens.placeholder.len) return true;
        return scanner.kind == .header and protectedScheme(content);
    }

    fn functionKey(scanner: *Scanner, name: Match) bool {
        if (scanner.mode != .durable or name.delimiter != '=' or !std.mem.eql(u8, name.name, "key")) return false;
        const entry = scanner.top() orelse return false;
        if (entry.close != ')' or entry.depth != null) return false;
        const text = scanner.text;
        if (!std.ascii.isAlphabetic(text[name.value]) and text[name.value] != '_') return false;
        var end = name.value;
        while (end < text.len and (wordByte(text[end]) or text[end] == '.')) end += 1;
        return end < text.len and (whitespaceAt(text, end) > end or std.mem.indexOfScalar(u8, "(),", text[end]) != null);
    }

    fn nameAt(scanner: *const Scanner, start: usize, kind: Kind, mode: tokens.Mode) ?Match {
        const text = scanner.text;
        if (start == text.len or !nameByte(text[start])) return null;
        if (kind == .cookie_session) return cookieAssignment(text, start);
        if (start > 0 and nameByte(text[start - 1])) return null;
        const end = takeName(text, start);
        const name = text[start..end];
        switch (kind) {
            .credential => if (!arguments.isCredentialName(name)) return null,
            .cookie_session => return null,
            .header, .header_pair => {
                if (!equalsAny(name, &.{ "authorization", "proxy-authorization", "cookie", "cookies", "set-cookie", "set-cookies" }))
                    return null;
                if (kind == .header_pair) return headerPair(text, name, end);
                if (start > 0 and headerByte(text[start - 1]) and !quote(text[start - 1])) return null;
                if (start >= 2 and (text[start - 1] == '\'' or text[start - 1] == '`') and headerByte(text[start - 2])) return null;
            },
        }
        var at = end;
        const close = slashEnd(text, end);
        if (close < text.len and quote(text[close])) {
            if (kind == .header and text[close] != '"' and (start == 0 or !quote(text[start - 1]))) return null;
            at = close + 1;
        }
        const delimiter = space(text, at, mode);
        if (delimiter == text.len) return null;
        const byte = text[delimiter];
        if (byte == '=' or byte == ':') {
            const width: usize = if (byte == '=' and delimiter + 1 < text.len and text[delimiter + 1] == '>') 2 else 1;
            return .{ .name = name, .value = space(text, delimiter + width, mode), .delimiter = byte };
        }
        if (kind != .header or delimiter == at or !endsAscii(name, "authorization") or !hasScheme(text[delimiter..])) return null;
        return .{ .name = name, .value = delimiter, .delimiter = null };
    }

    fn track(scanner: *Scanner, to: usize) tokens.Error!void {
        const text = scanner.text;
        var slashes: usize = trailingSlashes(text, scanner.tracked, 0);
        for (text[scanner.tracked..to]) |byte| {
            defer slashes = if (byte == '\\') slashes + 1 else 0;
            if (quote(byte)) {
                const inner = scanner.stringIndex();
                if (inner) |index| {
                    if (scanner.stack[index].close != byte) continue;
                    var candidate: ?usize = index;
                    while (candidate) |entry| {
                        const opened = scanner.stack[entry];
                        const depth = opened.depth orelse return error.RedactionLimitExceeded;
                        if (slashes % (2 * (depth + 1)) == depth) {
                            scanner.depth = entry;
                            break;
                        }
                        candidate = if (entry == 0) null else scanner.stack[entry - 1].string;
                    }
                    if (candidate != null) continue;
                }
                // Each nested string doubles escaping. The trailing one bits
                // recover the quote's escape depth from its backslash run.
                const depth = (slashes ^ (slashes + 1)) >> 1;
                try scanner.push(.{ .close = byte, .depth = depth, .string = scanner.depth });
                continue;
            }
            if (closer(byte)) |close| {
                try scanner.push(.{ .close = close, .string = scanner.stringIndex() });
            } else if (scanner.top()) |entry| {
                if (entry.depth == null and entry.close == byte) scanner.depth -= 1;
            }
        }
        scanner.tracked = to;
    }

    fn push(scanner: *Scanner, open: Open) tokens.Error!void {
        if (scanner.depth == scanner.stack.len) return error.RedactionLimitExceeded;
        scanner.stack[scanner.depth] = open;
        scanner.depth += 1;
    }

    fn top(scanner: *const Scanner) ?Open {
        if (scanner.depth == 0) return null;
        return scanner.stack[scanner.depth - 1];
    }

    fn stringIndex(scanner: *const Scanner) ?usize {
        const entry = scanner.top() orelse return null;
        return entry.string;
    }

    fn stringContext(scanner: *const Scanner) ?Open {
        const index = scanner.stringIndex() orelse return null;
        return scanner.stack[index];
    }

    fn cachedUntil(scanner: *Scanner, start: usize, cache: *Range, bytes: []const u8) usize {
        if (cache.covers(start)) return cache.end;
        const end = std.mem.indexOfAnyPos(u8, scanner.text, start, bytes) orelse scanner.text.len;
        cache.* = .{ .from = start, .end = end };
        return end;
    }

    fn nextName(scanner: *Scanner, start: usize, quoted: bool) usize {
        // Each search proves that the interval before its result is empty.
        const cache = if (quoted) &scanner.next_quoted else &scanner.next_name;
        if (cache.covers(start)) return cache.end;
        const text = scanner.text;
        var cursor = start;
        while (cursor < text.len) {
            if (!quoted or (cursor > 0 and quote(text[cursor - 1]))) {
                if (scanner.nameAt(cursor, .credential, .durable) != null) break;
                if (scanner.nameAt(cursor, .header, .diagnostic)) |header| {
                    if (header.delimiter != null) break;
                }
            }
            cursor = if (nameByte(text[cursor])) takeName(text, cursor) else cursor + 1;
        }
        cache.* = .{ .from = start, .end = cursor };
        return cursor;
    }

    fn quotedValue(scanner: *Scanner, start: usize, opener: usize) Extent {
        const text = scanner.text;
        const depth = opener - start;
        const modulus = 2 * (depth + 1);
        var extent = extentOfQuote(text, opener, depth, modulus, text.len);
        if (scanner.stringContext()) |inner| {
            if (inner.close != text[opener]) {
                extent = extentOfQuote(text, opener, depth, modulus *| (2 * (inner.depth.? + 1)), text.len);
            }
        } else if (depth == 0) {
            const longer = extentOfQuote(text, opener, depth, 4, text.len);
            if (longer.end != extent.end) {
                const next = scanner.nextName(extent.end, false);
                if (next >= longer.end) extent = longer else if (!onlySeparators(text[extent.end..next]))
                    extent = .{ .end = next };
            }
        }
        if (!extent.closed and scanner.mode == .durable) {
            extent.end = @min(extent.end, scanner.cachedUntil(opener, &scanner.line, "\r\n"));
        }
        if (depth == 0) {
            while (extent.closed) {
                const plus = continuationSpace(text, extent.end);
                if (plus == text.len or text[plus] != '+') break;
                const next = continuationSpace(text, plus + 1);
                if (next == text.len or !quote(text[next])) break;
                extent = extentOfQuote(text, next, 0, 2, text.len);
            }
        }
        return extent;
    }

    fn bareValue(scanner: *Scanner, start: usize) tokens.Error!Extent {
        const text = scanner.text;
        const header = scanner.kind == .header;
        const bound = if (scanner.mode == .diagnostic) text.len else scanner.cachedUntil(start, &scanner.line, "\r\n");
        const inner = scanner.stringContext();
        var end = start;
        var next = scanner.nextName(start + 1, header);
        while (end < text.len) {
            if (end == next) break;
            if (end > next) next = scanner.nextName(end, header);
            if (end == next) break;
            const byte = text[end];
            if (closer(byte) != null) {
                const open = end;
                const extent = try scanner.container(open, bound);
                end = extent.end;
                if (!extent.closed) return .{ .end = @max(open, @min(end, bound)) };
                if (header and open == start and (end == text.len or whitespaceAt(text, end) > end or
                    std.mem.indexOfScalar(u8, ",;\"'`\\)]}", text[end]) != null)) break;
                continue;
            }
            if (byte == '<') {
                const angle = scanner.cachedUntil(end, &scanner.angle, ">\r\n");
                if (angle < text.len and text[angle] == '>') {
                    end = angle + 1;
                    continue;
                }
            }
            const open = slashEnd(text, end);
            if (open < text.len and quote(text[open])) {
                const depth = open - end;
                if (inner) |string| {
                    const level = string.depth.?;
                    if (text[open] == string.close and depth % (2 * (level + 1)) <= level) break;
                } else if (!header and scanner.depth > 0) break;
                if (open == end and end > start and end + 1 < text.len and wordByte(text[end - 1]) and wordByte(text[end + 1])) {
                    end += 1;
                    continue;
                }
                const extent = extentOfQuote(text, open, depth, 2 * (depth + 1), @max(open + 1, bound));
                if (!extent.closed) return .{ .end = @max(end, @min(extent.end, bound)) };
                end = extent.end;
                continue;
            }
            if (byte == '\r' or byte == '\n') break;
            if (!header and ((byte == '&' and separates(text, end)) or
                ((byte == ',' or byte == ';') and (scanner.depth > 0 or separates(text, end))))) break;
            if (!header and scanner.mode == .durable and (byte == ' ' or byte == '\t')) {
                const after = space(text, end, .durable);
                if (!constructor(text[start..end], text, after)) break;
                end = after;
                continue;
            }
            if (scanner.closesEnclosing(end)) break;
            end = @max(end + 1, open);
        }
        const clipped = userinfoEnd(text, start, trimSpace(text, start, end));
        return .{ .end = clipped };
    }

    fn closesEnclosing(scanner: *const Scanner, end: usize) bool {
        const byte = scanner.text[end];
        if (byte != ')' and byte != ']' and byte != '}') return false;
        var at = end;
        var count = scanner.depth;
        while (count > 0 and at < scanner.text.len) {
            const entry = scanner.stack[count - 1];
            if (entry.depth != null or entry.close != scanner.text[at]) break;
            at += 1;
            count -= 1;
        }
        if (at == end) return false;
        const text = scanner.text;
        if (at == text.len or whitespaceAt(text, at) > at or std.mem.indexOfScalar(u8, ",;\"'`", text[at]) != null) return true;
        const first = slashEnd(text, at);
        return first != at and first < text.len and quote(text[first]);
    }

    fn container(scanner: *Scanner, start: usize, bound: usize) tokens.Error!Extent {
        const text = scanner.text;
        const stop = @max(start + 1, bound);
        const first = try extentOfContainer(text, start, stop);
        if (first.closed or scanner.mode == .diagnostic) return first;
        const trimmed = trimSpace(text, start, stop);
        if (trimmed <= start or std.mem.indexOfScalar(u8, "[{(,", text[trimmed - 1]) == null) return first;
        // A pretty-printed value can continue past its line after an opener
        // or comma. Charge extensions to a common budget for the input.
        const window = @min(text.len, start +| @max(container_window, scanner.remaining));
        if (window <= stop) return first;
        const extended = try extentOfContainer(text, start, window);
        scanner.remaining -|= extended.end - start;
        return extended;
    }
};

const Range = struct {
    from: usize = 1,
    end: usize = 0,

    fn covers(range: Range, start: usize) bool {
        return start >= range.from and start <= range.end;
    }
};

fn append(out: *std.ArrayList(u8), allocator: Allocator, budget: usize, value: []const u8) tokens.Error!void {
    if (value.len > budget - out.items.len) return error.RedactionLimitExceeded;
    try out.appendSlice(allocator, value);
}

fn wordByte(byte: u8) bool {
    return std.ascii.isAlphanumeric(byte) or byte == '_';
}

fn nameByte(byte: u8) bool {
    return wordByte(byte) or byte == '-';
}

fn takeName(text: []const u8, start: usize) usize {
    var end = start;
    while (end < text.len and nameByte(text[end])) end += 1;
    return end;
}

fn headerByte(byte: u8) bool {
    return nameByte(byte) or std.mem.indexOfScalar(u8, "!#$%&'*+.^`|~", byte) != null;
}

fn endsAscii(text: []const u8, suffix: []const u8) bool {
    return text.len >= suffix.len and std.ascii.eqlIgnoreCase(text[text.len - suffix.len ..], suffix);
}

fn equalsAny(text: []const u8, values: []const []const u8) bool {
    for (values) |value| if (std.ascii.eqlIgnoreCase(text, value)) return true;
    return false;
}

fn hasScheme(text: []const u8) bool {
    for ([_][]const u8{ "Token", "TOKEN", "Bearer", "bearer", "BEARER", "Basic", "BASIC" }) |scheme| {
        if (!std.mem.startsWith(u8, text, scheme)) continue;
        const next = space(text, scheme.len, .durable);
        if (next > scheme.len and next < text.len and whitespaceAt(text, next) == next) return true;
    }
    return false;
}

fn protectedScheme(text: []const u8) bool {
    for ([_][]const u8{ "bearer", "basic" }) |scheme| {
        if (text.len < scheme.len or !std.ascii.eqlIgnoreCase(text[0..scheme.len], scheme)) continue;
        const next = space(text, scheme.len, .diagnostic);
        if (next > scheme.len and std.mem.startsWith(u8, text[next..], "[REDACTED")) return true;
    }
    return false;
}

fn space(text: []const u8, start: usize, mode: tokens.Mode) usize {
    var at = start;
    while (at < text.len) {
        const next = if (mode == .durable)
            (if (text[at] == ' ' or text[at] == '\t') at + 1 else at)
        else
            whitespaceAt(text, at);
        if (next == at) break;
        at = next;
    }
    return at;
}

fn whitespaceAt(text: []const u8, start: usize) usize {
    return if (start >= text.len) start else arguments.whitespaceAt(text, start);
}

fn trimSpace(text: []const u8, start: usize, end: usize) usize {
    var right = end;
    while (right > start) {
        var left = right - 1;
        while (left > start and (text[left] & 0xc0) == 0x80) left -= 1;
        if (whitespaceAt(text, left) != right) break;
        right = left;
    }
    return right;
}

fn quote(byte: u8) bool {
    return byte == '"' or byte == '\'' or byte == '`';
}

fn slashEnd(text: []const u8, start: usize) usize {
    var end = start;
    while (end < text.len and text[end] == '\\') end += 1;
    return end;
}

fn trailingSlashes(text: []const u8, end: usize, floor: usize) usize {
    var start = end;
    while (start > floor and text[start - 1] == '\\') start -= 1;
    return end - start;
}

fn extentOfQuote(text: []const u8, open: usize, depth: usize, modulus: usize, limit: usize) Extent {
    var at = open + 1;
    var slashes: usize = 0;
    while (at < limit) : (at += 1) {
        if (text[at] == text[open] and slashes % modulus == depth) return .{ .end = at + 1, .closed = true };
        slashes = if (text[at] == '\\') slashes + 1 else 0;
    }
    return .{ .end = at };
}

fn closer(byte: u8) ?u8 {
    return switch (byte) {
        '{' => '}',
        '[' => ']',
        '(' => ')',
        else => null,
    };
}

fn extentOfContainer(text: []const u8, start: usize, limit: usize) tokens.Error!Extent {
    var stack: [max_nesting]u8 = undefined;
    var depth: usize = 0;
    var at = start;
    var slashes: usize = 0;
    while (at < limit) {
        const byte = text[at];
        if (quote(byte)) {
            const extent = extentOfQuote(text, at, slashes, 2 * (slashes + 1), limit);
            if (!extent.closed) return extent;
            at = extent.end;
            slashes = 0;
            continue;
        }
        if (closer(byte)) |close| {
            if (depth == stack.len) return error.RedactionLimitExceeded;
            stack[depth] = close;
            depth += 1;
        } else if (depth != 0 and byte == stack[depth - 1]) {
            depth -= 1;
            if (depth == 0) return .{ .end = at + 1, .closed = true };
        }
        at += 1;
        slashes = if (byte == '\\') slashes + 1 else 0;
    }
    return .{ .end = at };
}

fn cookieValue(text: []const u8, start: usize) Extent {
    if (text[start] == '\'' or text[start] == '"') {
        return extentOfQuote(text, start, 0, 2, text.len);
    }
    var at = start;
    while (at < text.len and whitespaceAt(text, at) == at and text[at] != ';' and text[at] != ',') at += 1;
    return .{ .end = at };
}

fn cookieAssignment(text: []const u8, start: usize) ?Match {
    if (start > 0 and (std.ascii.isAlphanumeric(text[start - 1]) or text[start - 1] == '-')) return null;
    for ([_][]const u8{ "cookie", "session" }) |name| {
        if (name.len > text.len - start or !std.ascii.eqlIgnoreCase(name, text[start..][0..name.len])) continue;
        var end = start + name.len;
        if (end < text.len and std.ascii.toLower(text[end]) == 's') end += 1;
        const delimiter = space(text, end, .diagnostic);
        if (delimiter < text.len and text[delimiter] == '=')
            return .{ .name = text[start..end], .value = space(text, delimiter + 1, .diagnostic), .delimiter = '=' };
    }
    return null;
}

fn headerPair(text: []const u8, name: []const u8, end: usize) ?Match {
    const close = slashEnd(text, end);
    if (close == text.len or !quote(text[close])) return null;
    const comma = space(text, close + 1, .diagnostic);
    if (comma == text.len or text[comma] != ',') return null;
    const start = space(text, comma + 1, .diagnostic);
    const open = slashEnd(text, start);
    if (open == text.len or !quote(text[open])) return null;
    return .{ .name = name, .value = start, .delimiter = null };
}

fn onlySeparators(text: []const u8) bool {
    var at: usize = 0;
    while (at < text.len) {
        if (std.mem.indexOfScalar(u8, ",;&", text[at]) != null) {
            at += 1;
            continue;
        }
        const next = whitespaceAt(text, at);
        if (next == at) return false;
        at = next;
    }
    return true;
}

fn continuationSpace(text: []const u8, start: usize) usize {
    var at = space(text, start, .diagnostic);
    while (at < text.len and text[at] == '\\') {
        const close = slashEnd(text, at);
        if (close == text.len or std.mem.indexOfScalar(u8, "nrt", text[close]) == null) break;
        at = space(text, close + 1, .diagnostic);
    }
    return at;
}

fn constructor(run: []const u8, text: []const u8, next: usize) bool {
    if (std.mem.eql(u8, run, "new")) return true;
    if (next == text.len or closer(text[next]) == null or run.len == 0) return false;
    if (std.mem.indexOfScalar(u8, ")]>", run[run.len - 1]) != null) return true;
    for (run) |byte| if (!wordByte(byte) and byte != '$' and byte != '.') return false;
    return true;
}

fn separates(text: []const u8, end: usize) bool {
    const bounded = text[0..@min(text.len, end + 64)];
    var at = end + 1;
    if (text[end] != '&') {
        if (at == text.len or whitespaceAt(text, at) > at) return true;
        at = slashEnd(bounded, at);
        if (at < bounded.len and quote(bounded[at])) at += 1;
    }
    if (at == bounded.len or !(std.ascii.isAlphabetic(bounded[at]) or bounded[at] == '_')) return false;
    while (at < bounded.len and (nameByte(bounded[at]) or bounded[at] == '.')) at += 1;
    if (text[end] == '&') return at < bounded.len and bounded[at] == '=';
    at = slashEnd(bounded, at);
    if (at < bounded.len and quote(bounded[at])) at += 1;
    at = space(bounded, at, .diagnostic);
    return at < bounded.len and (bounded[at] == '=' or bounded[at] == ':');
}

fn userinfoEnd(text: []const u8, start: usize, end: usize) usize {
    if (start == end or start < 3 or (text[start - 1] != '=' and text[start - 1] != ':')) return end;
    const before = text[start -| 128 .. start - 1];
    const open = std.mem.lastIndexOf(u8, before, "//") orelse return end;
    if (std.mem.indexOfAny(u8, before[open + 2 ..], "/@?# \t\r\n") != null) return end;
    const value = text[start..end];
    const authority = std.mem.indexOfAny(u8, value, "/?#") orelse value.len;
    const at = std.mem.lastIndexOfScalar(u8, value[0..authority], '@') orelse return end;
    return if (at > 0) start + at else end;
}
