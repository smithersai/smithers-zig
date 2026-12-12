//! Static tokenization shared with the registry's two slash readings.
const std = @import("std");
const identifiers = @import("module_scan_unicode.zig");

pub const Kind = enum { identifier, number, punctuation, regex, string };
pub const Token = struct {
    kind: Kind,
    value: []const u8,
    raw_start: usize,
    raw_end: usize,
    start: u32,
    end: u32,
    escaped: bool = false,
};

pub const Error = std.mem.Allocator.Error || std.Io.Cancelable || error{ ScannerLimit, InvalidStaticSource };
pub const Reading = enum { likely, alternate };
pub const Tokens = struct { items: []const Token, unparsed: bool };

pub fn tokenize(allocator: std.mem.Allocator, io: std.Io, input: []const u8, reading: Reading, limit: usize) Error!Tokens {
    var lexer: Lexer = .{ .allocator = allocator, .input = input, .limit = limit };
    var templates: [64]Template = undefined;
    var frames: usize = 0;
    var heads: std.ArrayList(bool) = .empty;
    defer heads.deinit(allocator);
    var closes_condition = false;
    var offset: usize = 0;
    var unparsed = false;
    while (offset < input.len) {
        try io.checkCancel();
        const frame = if (frames == 0) null else &templates[frames - 1];
        const in_text = if (frame) |current| !current.expression else false;
        const trivia = if (in_text) Trivia{ .offset = offset } else try skipTrivia(input, offset);
        if (trivia.unclosed) {
            unparsed = true;
            break;
        }
        const start = trivia.offset;
        if (start == input.len) break;
        if (in_text or input[start] == '`') {
            const opening = !in_text;
            const chunk = templateChunk(input, start, opening);
            if ((!chunk.closed and !chunk.interpolation) or (opening and chunk.interpolation and frames == templates.len)) {
                unparsed = true;
                break;
            }
            try lexer.append(.string, start, chunk.end, input[start..chunk.end], false);
            if (chunk.interpolation) {
                if (opening) {
                    templates[frames] = .{ .expression = true };
                    frames += 1;
                } else frame.?.expression = true;
                try lexer.substitutionStart();
                try heads.append(allocator, false);
            } else if (!opening) {
                frames -= 1;
            }
            closes_condition = false;
            offset = chunk.end;
            continue;
        }
        if (try name(allocator, input, start)) |word| {
            try lexer.append(.identifier, start, word.end, word.value, word.escaped);
            offset = word.end;
            closes_condition = false;
            continue;
        }
        const current = input[start];
        if (std.ascii.isDigit(current)) {
            offset = start + 1;
            while (offset < input.len and isNumberPart(input[offset])) offset += 1;
            try lexer.append(.number, start, offset, input[start..offset], false);
            closes_condition = false;
            continue;
        }
        if (current == '"' or current == '\'') {
            offset = quotedEnd(input, start) orelse {
                unparsed = true;
                break;
            };
            try lexer.append(.string, start, offset, input[start..offset], false);
            closes_condition = false;
            continue;
        }
        if (current == '/' and canStartRegex(lexer.tokens.items, closes_condition, trivia.line_break, reading)) {
            offset = regexEnd(input, start) orelse {
                unparsed = true;
                break;
            };
            try lexer.append(.regex, start, offset, input[start..offset], false);
            closes_condition = false;
            continue;
        }
        const point = try scalar(input, start);
        offset = point.end;
        closes_condition = false;
        if (frame) |template| {
            if (current == '{') template.braces += 1;
            if (current == '}') {
                if (template.braces == 0) {
                    template.expression = false;
                    _ = heads.pop();
                    try lexer.append(.punctuation, start, offset, ")", false);
                    continue;
                }
                template.braces -= 1;
            }
        }
        if (current == '(') {
            const tokens = lexer.tokens.items;
            try heads.append(allocator, keyword(previous(tokens, 1), previous(tokens, 2), &.{ "if", "while", "for", "with" }));
        } else if (current == ')') {
            closes_condition = heads.pop() orelse false;
        }
        try lexer.append(.punctuation, start, offset, input[start..offset], false);
    }
    return .{ .items = lexer.tokens.items, .unparsed = unparsed or frames != 0 };
}

const Lexer = struct {
    allocator: std.mem.Allocator,
    input: []const u8,
    limit: usize,
    tokens: std.ArrayList(Token) = .empty,
    position: usize = 0,
    units: u32 = 0,

    fn append(lexer: *Lexer, kind: Kind, start: usize, end: usize, value: []const u8, escaped: bool) Error!void {
        const first = try lexer.advance(start);
        const last = try lexer.advance(end);
        try lexer.emit(.{ .kind = kind, .value = value, .raw_start = start, .raw_end = end, .start = first, .end = last, .escaped = escaped });
    }

    fn advance(lexer: *Lexer, position: usize) Error!u32 {
        const count = std.unicode.calcUtf16LeLen(lexer.input[lexer.position..position]) catch return error.InvalidStaticSource;
        const length = std.math.cast(u32, count) orelse return error.ScannerLimit;
        lexer.units = std.math.add(u32, lexer.units, length) catch return error.ScannerLimit;
        lexer.position = position;
        return lexer.units;
    }

    fn emit(lexer: *Lexer, token: Token) Error!void {
        if (lexer.tokens.items.len == lexer.limit) return error.ScannerLimit;
        try lexer.tokens.append(lexer.allocator, token);
    }

    fn substitutionStart(lexer: *Lexer) Error!void {
        try lexer.emit(.{
            .kind = .punctuation,
            .value = "(",
            .raw_start = lexer.position - 2,
            .raw_end = lexer.position,
            .start = lexer.units - 2,
            .end = lexer.units,
        });
    }
};

const Template = struct { expression: bool, braces: usize = 0 };
const Chunk = struct { end: usize, interpolation: bool = false, closed: bool = false };

fn templateChunk(input: []const u8, start: usize, opening: bool) Chunk {
    var offset = start + @as(usize, @intFromBool(opening));
    while (offset < input.len) : (offset += 1) {
        switch (input[offset]) {
            '\\' => offset += 1,
            '`' => return .{ .end = offset + 1, .closed = true },
            '$' => if (offset + 1 < input.len and input[offset + 1] == '{') {
                return .{ .end = offset + 2, .interpolation = true };
            },
            else => {},
        }
    }
    return .{ .end = input.len };
}

const Trivia = struct { offset: usize, line_break: bool = false, unclosed: bool = false };
fn skipTrivia(input: []const u8, start: usize) Error!Trivia {
    var result: Trivia = .{ .offset = start };
    while (result.offset < input.len) {
        const point = try scalar(input, result.offset);
        if (space(point.value)) {
            result.line_break = result.line_break or line(point.value);
            result.offset = point.end;
            continue;
        }
        if (std.mem.startsWith(u8, input[result.offset..], "//")) {
            result.offset += 2;
            while (result.offset < input.len) {
                const next = try scalar(input, result.offset);
                if (line(next.value)) break;
                result.offset = next.end;
            }
        } else if (std.mem.startsWith(u8, input[result.offset..], "/*")) {
            const content = result.offset + 2;
            const end = std.mem.indexOf(u8, input[content..], "*/") orelse return .{ .offset = input.len, .unclosed = true };
            const between = input[content .. content + end];
            result.line_break = result.line_break or std.mem.indexOfAny(u8, between, "\n\r") != null or
                std.mem.indexOf(u8, between, "\u{2028}") != null or std.mem.indexOf(u8, between, "\u{2029}") != null;
            result.offset = content + end + 2;
        } else break;
    }
    return result;
}

fn line(point: u21) bool {
    return point == '\n' or point == '\r' or point == 0x2028 or point == 0x2029;
}

fn space(point: u21) bool {
    return switch (point) {
        0x09...0x0d, ' ', 0xa0, 0x1680, 0x2000...0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff => true,
        else => false,
    };
}

fn quotedEnd(input: []const u8, start: usize) ?usize {
    var offset = start + 1;
    const quote = input[start];
    while (offset < input.len) : (offset += 1) {
        if (input[offset] == quote) return offset + 1;
        if (input[offset] == '\\') offset += 1;
    }
    return null;
}

fn regexEnd(input: []const u8, start: usize) ?usize {
    var in_class = false;
    var offset = start + 1;
    while (offset < input.len) : (offset += 1) {
        switch (input[offset]) {
            '\\' => offset += 1,
            '[' => in_class = true,
            ']' => in_class = false,
            '/' => if (!in_class) {
                offset += 1;
                while (offset < input.len and std.ascii.isAlphabetic(input[offset])) offset += 1;
                return offset;
            },
            else => {},
        }
    }
    return null;
}

fn isNumberPart(point: u8) bool {
    return std.ascii.isAlphanumeric(point) or point == '_' or point == '.';
}

pub fn previous(tokens: []const Token, offset: usize) ?Token {
    return if (tokens.len >= offset) tokens[tokens.len - offset] else null;
}

fn eq(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}

pub fn any(value: []const u8, alternatives: []const []const u8) bool {
    for (alternatives) |alternative| if (eq(value, alternative)) return true;
    return false;
}

fn property(token: Token, prior: ?Token) bool {
    return token.value[0] == '#' or (prior != null and prior.?.kind == .punctuation and eq(prior.?.value, "."));
}

fn keyword(token: ?Token, prior: ?Token, names: []const []const u8) bool {
    const candidate = token orelse return false;
    return candidate.kind == .identifier and !candidate.escaped and !property(candidate, prior) and any(candidate.value, names);
}

fn canStartRegex(tokens: []const Token, closes_condition: bool, line_break: bool, reading: Reading) bool {
    const token = previous(tokens, 1) orelse return true;
    const prior = previous(tokens, 2);
    const ambiguous = line_break and reading == .alternate;
    if (token.kind == .identifier) {
        if (keyword(token, prior, &.{
            "await", "break",      "case", "continue", "debugger", "delete", "do",   "else",
            "in",    "instanceof", "new",  "return",   "throw",    "typeof", "void", "yield",
        })) return true;
        if (!property(token, prior) and keyword(prior, previous(tokens, 3), &.{ "break", "continue" })) return true;
        return ambiguous;
    }
    if (token.kind != .punctuation) return ambiguous;
    if (any(token.value, &.{ "+", "-" }) and prior != null and eq(token.value, prior.?.value) and prior.?.raw_end == token.raw_start) return false;
    if (eq(token.value, ")")) return closes_condition or ambiguous;
    if (eq(token.value, "]")) return ambiguous;
    if (eq(token.value, "}")) return reading == .likely;
    return token.value.len == 1 and std.mem.indexOfScalar(u8, "([{,:;=!?&|+-*%^~<>", token.value[0]) != null;
}

const Scalar = struct { value: u21, end: usize };
pub fn scalar(input: []const u8, start: usize) Error!Scalar {
    if (start >= input.len) return error.InvalidStaticSource;
    const width = std.unicode.utf8ByteSequenceLength(input[start]) catch return error.InvalidStaticSource;
    if (width > input.len - start) return error.InvalidStaticSource;
    return .{
        .value = std.unicode.utf8Decode(input[start..][0..width]) catch return error.InvalidStaticSource,
        .end = start + width,
    };
}

pub fn escape(input: []const u8, start: usize) ?Scalar {
    if (!std.mem.startsWith(u8, input[start..], "\\u")) return null;
    const after = start + 2;
    if (after < input.len and input[after] == '{') {
        const first = after + 1;
        const close = std.mem.indexOfScalar(u8, input[first..][0..@min(7, input.len - first)], '}') orelse return null;
        return .{ .value = hexScalar(input[first..][0..close]) orelse return null, .end = first + close + 1 };
    }
    if (input.len - after < 4) return null;
    return .{ .value = hexScalar(input[after..][0..4]) orelse return null, .end = after + 4 };
}

pub fn hexScalar(input: []const u8) ?u21 {
    if (input.len == 0 or input.len > 6) return null;
    var point: u21 = 0;
    for (input) |digit| {
        const nibble = std.fmt.charToDigit(digit, 16) catch return null;
        const value = @as(u32, point) * 16 + nibble;
        if (value > 0x10ffff) return null;
        point = @intCast(value);
    }
    return point;
}

const Name = struct { value: []const u8, end: usize, escaped: bool };
fn name(allocator: std.mem.Allocator, source: []const u8, start: usize) Error!?Name {
    const first = start + @as(usize, @intFromBool(source[start] == '#'));
    var offset = first;
    var copied: usize = start;
    var escaped: std.ArrayList(u8) = .empty;
    defer escaped.deinit(allocator);
    while (offset < source.len) {
        const decoded = escape(source, offset);
        const point = decoded orelse try scalar(source, offset);
        if (!(if (offset == first) startName(point.value) else continueName(point.value))) break;
        if (decoded != null) {
            try escaped.appendSlice(allocator, source[copied..offset]);
            var bytes: [4]u8 = undefined;
            const count = std.unicode.utf8Encode(point.value, &bytes) catch return error.InvalidStaticSource;
            try escaped.appendSlice(allocator, bytes[0..count]);
            copied = point.end;
        }
        offset = point.end;
    }
    if (offset == first) return null;
    if (copied == start) return .{ .value = source[start..offset], .end = offset, .escaped = false };
    try escaped.appendSlice(allocator, source[copied..offset]);
    return .{ .value = try escaped.toOwnedSlice(allocator), .end = offset, .escaped = true };
}

fn startName(point: u21) bool {
    if (point < 0x80) return std.ascii.isAlphabetic(@intCast(point)) or point == '$' or point == '_';
    return rangeContains(&identifiers.start, point);
}

fn continueName(point: u21) bool {
    if (point < 0x80) return startName(point) or std.ascii.isDigit(@intCast(point));
    return point == 0x200c or point == 0x200d or rangeContains(&identifiers.start, point) or rangeContains(&identifiers.extra, point);
}

fn rangeContains(ranges: []const [2]u21, point: u21) bool {
    var lower: usize = 0;
    var upper = ranges.len;
    while (lower < upper) {
        const middle = lower + (upper - lower) / 2;
        const range = ranges[middle];
        if (point < range[0]) upper = middle else if (point > range[1]) lower = middle + 1 else return true;
    }
    return false;
}
