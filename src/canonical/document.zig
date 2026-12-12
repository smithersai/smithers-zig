//! JSON.parse-compatible document input for the legacy serializer's escaped UTF-16.
const std = @import("std");
const Allocator = std.mem.Allocator;
const Scanner = std.json.Scanner;
const Parsed = std.json.Parsed(std.json.Value);

pub const Error = Allocator.Error || error{CanonicalMalformed};
pub const ProfileError = Error || error{ CanonicalDuplicateMember, CanonicalDocumentTooLarge };
pub const Profile = struct {
    max_bytes: usize,
    max_depth: ?usize = null,
    max_tokens: ?usize = null,
    duplicate_members: enum { use_last, reject } = .use_last,
    preserve_number_lexemes: bool = false,
};

const parse_options: std.json.ParseOptions = .{ .allocate = .alloc_always, .duplicate_field_behavior = .use_last };

pub fn parseStrict(allocator: Allocator, document: []const u8) Error!Parsed {
    return std.json.parseFromSlice(std.json.Value, allocator, document, parse_options) catch |err| convertError(err);
}

pub fn parseLegacy(allocator: Allocator, document: []const u8) Error!Parsed {
    return parseLegacyWith(allocator, document, .{ .max_bytes = document.len }) catch |err| return convertError(err);
}

pub fn parseLegacyWith(allocator: Allocator, document: []const u8, profile: Profile) ProfileError!Parsed {
    if (document.len > profile.max_bytes) return error.CanonicalDocumentTooLarge;
    if (!std.unicode.utf8ValidateSlice(document)) return error.CanonicalMalformed;
    var options = parse_options;
    options.max_value_len = document.len;
    options.parse_numbers = !profile.preserve_number_lexemes;
    options.duplicate_field_behavior = if (profile.duplicate_members == .reject) .@"error" else .use_last;

    var escaped = try Escaped.init(allocator, document);
    defer escaped.deinit(allocator);
    const rewritten = escaped.document orelse document;
    try checkProfile(allocator, rewritten, profile);
    if (escaped.document == null) return std.json.parseFromSlice(std.json.Value, allocator, document, options) catch |err| profileError(allocator, document, err);
    var source: LegacyScanner = .{
        .scanner = Scanner.initCompleteInput(allocator, rewritten),
        .remaining = escaped.patches.items,
    };
    defer source.scanner.deinit();
    return std.json.parseFromTokenSource(std.json.Value, allocator, &source, options) catch |err| profileError(allocator, rewritten, err);
}

fn checkProfile(allocator: Allocator, input: []const u8, profile: Profile) ProfileError!void {
    if (profile.max_depth == null and profile.max_tokens == null) return;
    const depth = profile.max_depth orelse std.math.maxInt(usize);
    const limit = profile.max_tokens orelse std.math.maxInt(usize);
    var scanner = Scanner.initCompleteInput(allocator, input);
    defer scanner.deinit();
    var count: usize = 0;
    while (true) {
        const token = scanner.next() catch |err| return convertError(err);
        switch (token) {
            .end_of_document => return,
            .partial_number, .partial_string, .partial_string_escaped_1, .partial_string_escaped_2, .partial_string_escaped_3, .partial_string_escaped_4 => continue,
            else => {},
        }
        if (count == limit or scanner.stackHeight() > depth) return error.CanonicalDocumentTooLarge;
        count += 1;
    }
}

fn profileError(allocator: Allocator, document: []const u8, err: anyerror) ProfileError {
    if (err != error.DuplicateField) return convertError(err);
    // A duplicate can be detected before the parser reaches malformed tail text.
    // Confirm the syntax before classifying the failure as a lexical refusal.
    if (!(std.json.validate(allocator, document) catch return error.OutOfMemory)) return error.CanonicalMalformed;
    return error.CanonicalDuplicateMember;
}

fn convertError(err: anyerror) Error {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.CanonicalMalformed,
    };
}

const Patch = struct {
    string: usize,
    byte: usize,
    unit: u16,
};

// Give the strict tokenizer a legal three-byte scalar in place of each lone
// unit. Restore the original unit at its decoded offset before a token enters
// the JSON value model. Ordinary U+E000 values are never interpreted as markers.
const Escaped = struct {
    document: ?[]u8 = null,
    patches: std.ArrayList(Patch) = .empty,

    fn init(allocator: Allocator, document: []const u8) Error!Escaped {
        var escaped: Escaped = .{};
        errdefer escaped.deinit(allocator);
        var position: usize = 0;
        var string: usize = 0;
        while (std.mem.findScalarPos(u8, document, position, '"')) |quote| {
            position = quote + 1;
            var decoded: usize = 0;
            while (position < document.len and document[position] != '"') {
                if (document[position] != '\\') {
                    position += 1;
                    decoded += 1;
                    continue;
                }
                if (document.len - position < 2) return error.CanonicalMalformed;
                switch (document[position + 1]) {
                    '"', '\\', '/', 'b', 'f', 'n', 'r', 't' => {
                        position += 2;
                        decoded += 1;
                    },
                    'u' => {
                        const unit = readUnit(document[position..]) orelse return error.CanonicalMalformed;
                        if (unit >= 0xd800 and unit <= 0xdbff) {
                            if (readUnit(document[position + 6 ..])) |next| {
                                if (next >= 0xdc00 and next <= 0xdfff) {
                                    position += 12;
                                    decoded += 4;
                                    continue;
                                }
                            }
                        }
                        if (unit >= 0xd800 and unit <= 0xdfff) {
                            const copy = escaped.document orelse allocated: {
                                const bytes = try allocator.dupe(u8, document);
                                escaped.document = bytes;
                                break :allocated bytes;
                            };
                            copy[position + 2 ..][0..4].* = "e000".*;
                            try escaped.patches.append(allocator, .{ .string = string, .byte = decoded, .unit = unit });
                        }
                        position += 6;
                        decoded += if (unit < 0x80) @as(usize, 1) else if (unit < 0x800) @as(usize, 2) else @as(usize, 3);
                    },
                    else => return error.CanonicalMalformed,
                }
            }
            if (position == document.len) return error.CanonicalMalformed;
            position += 1;
            string += 1;
        }
        return escaped;
    }

    fn deinit(escaped: *Escaped, allocator: Allocator) void {
        escaped.patches.deinit(allocator);
        if (escaped.document) |document| allocator.free(document);
    }
};

const LegacyScanner = struct {
    scanner: Scanner,
    remaining: []const Patch,
    string: usize = 0,

    pub const NextError = Scanner.NextError;
    pub const PeekError = Scanner.PeekError;
    pub const AllocError = Scanner.AllocError;

    pub fn next(source: *LegacyScanner) NextError!std.json.Token {
        if (source.remaining.len != 0) return error.SyntaxError;
        return source.scanner.next();
    }

    pub fn nextAllocMax(source: *LegacyScanner, allocator: Allocator, _: std.json.AllocWhen, maximum: usize) AllocError!std.json.Token {
        const token = try source.scanner.nextAllocMax(allocator, .alloc_always, maximum);
        if (token != .allocated_string) return token;
        const text = token.allocated_string;
        errdefer allocator.free(text);
        while (source.remaining.len != 0 and source.remaining[0].string == source.string) {
            const patch = source.remaining[0];
            if (patch.byte > text.len or text.len - patch.byte < 3) return error.SyntaxError;
            const scalar = text[patch.byte..][0..3];
            if (!std.mem.eql(u8, scalar, "\u{e000}")) return error.SyntaxError;
            _ = std.unicode.wtf8Encode(patch.unit, scalar) catch return error.SyntaxError;
            source.remaining = source.remaining[1..];
        }
        source.string += 1;
        return token;
    }
};

fn readUnit(text: []const u8) ?u16 {
    if (text.len < 6 or text[0] != '\\' or text[1] != 'u') return null;
    var unit: u16 = 0;
    for (text[2..6]) |digit| {
        const value = std.fmt.charToDigit(digit, 16) catch return null;
        unit = (unit << 4) | value;
    }
    return unit;
}
