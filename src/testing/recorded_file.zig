//! Read-only replay of the pinned FixtureStore JSON snapshot and journal.
const std = @import("std");
const builtin = @import("builtin");
pub const Store = @import("recorded_store.zig").Store;
const recorded = @import("recorded_model.zig");
const wire = @import("recorded_wire.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const File = Io.File;
const Dir = Io.Dir;
const Json = std.json.Value;
const Scanner = std.json.Scanner;

pub const OpenError = Io.Cancelable || error{ UnsafeFixturePath, FixtureChanged, FixtureReadFailed, UnsupportedFixtureFilesystem };
pub const Error = recorded.Error || wire.Error || OpenError || error{ InvalidFixturePath, FixtureFileLimit, InvalidFixtureJournal };

pub const OpenRegular = struct {
    context: ?*anyopaque = null,
    /// Open one named leaf without dereferencing links or blocking on pipes.
    open: *const fn (?*anyopaque, Io, Dir, []const u8) OpenError!File = openPosix,
};

pub const Options = struct {
    /// Combined raw bytes of the snapshot and journal, including a partial tail.
    max_input_bytes: usize = 32 * 1024 * 1024,
    /// Total admitted JSON tokens across both files.
    max_json_tokens: usize = 1_048_576,
    fixture: recorded.Fixture.Options = .{},
    open_regular: OpenRegular = .{},
};

pub const journal_suffix = ".journal";
pub const max_name_bytes = 255;
const max_json_depth = 128;
const max_safe_integer = 9_007_199_254_740_991.0;

/// Load from a pinned directory using a single basename. The journal is read
/// before the base, as in FixtureStore. This accepts the journal left behind
/// when publication finished before cleanup. Only complete LF-terminated
/// records are visible. The caller owns the fixture and no files are changed.
/// A concurrent change detected while reading is reported without fixture data.
pub fn load(allocator: Allocator, io: Io, directory: Dir, name: []const u8, options: Options) Error!?recorded.Fixture {
    const image = try capture(allocator, io, directory, name, options);
    defer image.deinit(allocator);
    return decodeImage(allocator, io, content(image.base), content(image.journal), options);
}

pub const Captured = struct { bytes: []const u8, stat: File.Stat };

pub const Image = struct {
    base: ?Captured,
    journal: ?Captured,

    pub fn deinit(image: Image, allocator: Allocator) void {
        if (image.base) |part| allocator.free(part.bytes);
        if (image.journal) |part| allocator.free(part.bytes);
    }
};

pub fn content(captured: ?Captured) ?[]const u8 {
    return if (captured) |part| part.bytes else null;
}

pub fn capture(allocator: Allocator, io: Io, directory: Dir, name: []const u8, options: Options) Error!Image {
    try io.checkCancel();
    try validateName(name);
    var buffer: [max_name_bytes]u8 = undefined;
    @memcpy(buffer[0..name.len], name);
    @memcpy(buffer[name.len..][0..journal_suffix.len], journal_suffix);
    const journal_name = buffer[0 .. name.len + journal_suffix.len];
    var bytes = options.max_input_bytes;
    const journal = try readOptional(allocator, io, directory, journal_name, &bytes, options.open_regular);
    errdefer if (journal) |part| allocator.free(part.bytes);
    const base = try readOptional(allocator, io, directory, name, &bytes, options.open_regular);
    return .{ .base = base, .journal = journal };
}

pub fn decodeImage(allocator: Allocator, io: Io, base: ?[]const u8, journal: ?[]const u8, options: Options) Error!?recorded.Fixture {
    const base_len = if (base) |part| part.len else 0;
    const journal_len = if (journal) |part| part.len else 0;
    if (base_len > options.max_input_bytes or journal_len > options.max_input_bytes - base_len) return error.FixtureFileLimit;
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const temporary = scratch.allocator();
    var tokens = options.max_json_tokens;
    var calls: std.ArrayList(recorded.RecordedCall) = .empty;
    var remaining_events = options.fixture.max_events;
    if (base) |text| {
        const input = try parse(temporary, io, text, &tokens);
        if (input != .object) return error.InvalidFixture;
        const entries = input.object.get("calls") orelse return error.InvalidFixture;
        if (entries != .array or entries.array.items.len > options.fixture.max_calls) return error.InvalidFixture;
        try calls.ensureTotalCapacity(temporary, entries.array.items.len);
        for (entries.array.items) |entry| {
            try io.checkCancel();
            const call = try wire.call(temporary, entry, remaining_events);
            remaining_events -= call.events.len;
            calls.appendAssumeCapacity(call);
        }
    }
    if (journal) |text| {
        const end = std.mem.findScalarLast(u8, text, '\n') orelse return finish(allocator, base, calls.items, options.fixture);
        var lines = std.mem.splitScalar(u8, text[0..end], '\n');
        var previous: ?usize = null;
        while (lines.next()) |line| {
            try io.checkCancel();
            const input = try parse(temporary, io, line, &tokens);
            if (input != .object) return error.InvalidFixtureJournal;
            const field = input.object.get("index") orelse return error.InvalidFixtureJournal;
            const index = try journalIndex(field, calls.items.len, previous);
            const entry = input.object.get("call") orelse return error.InvalidFixtureJournal;
            if (index == calls.items.len) {
                if (calls.items.len == options.fixture.max_calls) return error.InvalidFixture;
                const call = try wire.call(temporary, entry, remaining_events);
                remaining_events -= call.events.len;
                try calls.append(temporary, call);
            } else {
                // The call is already published but its wire still has to be
                // valid, including the same modelId invariant as new calls.
                const skipped = try wire.call(temporary, entry, options.fixture.max_events);
                const key = try recorded.canonicalRequestDigest(allocator, skipped.request);
                allocator.free(key);
            }
            previous = index;
        }
    }
    return finish(allocator, base, calls.items, options.fixture);
}

fn finish(allocator: Allocator, base: ?[]const u8, calls: []const recorded.RecordedCall, options: recorded.Fixture.Options) Error!?recorded.Fixture {
    if (base == null and calls.len == 0) return null;
    return try recorded.Fixture.init(allocator, calls, options);
}

fn journalIndex(value: Json, len: usize, previous: ?usize) Error!usize {
    const n = wire.number(value) catch return error.InvalidFixtureJournal;
    if (n < 0 or n > max_safe_integer or @trunc(n) != n) return error.InvalidFixtureJournal;
    const index = std.math.cast(usize, @as(u64, @intFromFloat(n))) orelse return error.InvalidFixtureJournal;
    if (index > len) return error.InvalidFixtureJournal;
    if (previous) |prior| {
        if (index <= prior or index - prior != 1) return error.InvalidFixtureJournal;
    }
    return index;
}

pub fn validateName(name: []const u8) Error!void {
    try validateComponent(name, max_name_bytes - journal_suffix.len);
}

fn validateComponent(name: []const u8, maximum: usize) Error!void {
    if (name.len == 0 or name.len > maximum or
        std.mem.findAny(u8, name, "/\\\x00") != null or std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, ".."))
        return error.InvalidFixturePath;
}

pub fn readOptional(allocator: Allocator, io: Io, directory: Dir, name: []const u8, remaining: *usize, opener: OpenRegular) Error!?Captured {
    try validateComponent(name, max_name_bytes);
    const named = directory.statFile(io, name, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => return normalizeRead(err),
    };
    try requireRegular(named);
    if (named.size > remaining.*) return error.FixtureFileLimit;
    const file = try opener.open(opener.context, io, directory, name);
    defer file.close(io);
    const opened = file.stat(io) catch |err| return normalizeRead(err);
    try requireRegular(opened);
    if (!sameFile(named, opened)) return error.FixtureChanged;
    const buffer = try allocator.alloc(u8, @intCast(opened.size));
    errdefer allocator.free(buffer);
    var offset: usize = 0;
    while (offset < buffer.len) {
        try io.checkCancel();
        const n = file.readPositional(io, &.{buffer[offset..][0..@min(64 * 1024, buffer.len - offset)]}, offset) catch |err| return normalizeRead(err);
        if (n == 0) return error.FixtureChanged;
        offset += n;
    }
    const observed = file.stat(io) catch |err| return normalizeRead(err);
    const entry = directory.statFile(io, name, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => return error.FixtureChanged,
        else => return normalizeRead(err),
    };
    if (!sameFile(named, observed) or !sameFile(named, entry)) return error.FixtureChanged;
    remaining.* -= buffer.len;
    return .{ .bytes = buffer, .stat = observed };
}

fn normalizeRead(err: anyerror) OpenError {
    return if (err == error.Canceled) error.Canceled else error.FixtureReadFailed;
}

fn requireRegular(entry: File.Stat) OpenError!void {
    if (entry.kind != .file or entry.nlink != 1) return error.UnsafeFixturePath;
}

pub fn sameFile(before: File.Stat, after: File.Stat) bool {
    return before.inode == after.inode and after.kind == .file and after.nlink == 1 and before.size == after.size and
        before.mtime.nanoseconds == after.mtime.nanoseconds and before.ctime.nanoseconds == after.ctime.nanoseconds;
}

fn openPosix(_: ?*anyopaque, io: Io, directory: Dir, name: []const u8) OpenError!File {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.UnsupportedFixtureFilesystem;
    try io.checkCancel();
    const handle = std.posix.openat(directory.handle, name, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .NONBLOCK = true, .NOCTTY = true, .CLOEXEC = true }, 0) catch |err| switch (err) {
        error.FileNotFound => return error.FixtureChanged,
        error.SymLinkLoop => return error.UnsafeFixturePath,
        else => return error.FixtureReadFailed,
    };
    return .{ .handle = handle, .flags = .{ .nonblocking = true } };
}

fn parse(allocator: Allocator, io: Io, bytes: []const u8, tokens: *usize) Error!Json {
    var source: BoundedScanner = .{ .scanner = Scanner.initCompleteInput(allocator, bytes), .tokens = tokens, .io = io };
    defer source.scanner.deinit();
    return std.json.parseFromTokenSourceLeaky(Json, allocator, &source, .{
        .allocate = .alloc_always,
        .duplicate_field_behavior = .use_last,
        .max_value_len = bytes.len,
        .parse_numbers = false,
    }) catch |err| switch (err) {
        error.OutOfMemory, error.Canceled, error.FixtureFileLimit => |cause| return cause,
        else => return error.InvalidFixture,
    };
}

const BoundedScanner = struct {
    scanner: Scanner,
    tokens: *usize,
    io: Io,
    depth: usize = 0,

    pub const NextError = Scanner.NextError;
    pub const PeekError = Scanner.PeekError;
    pub const AllocError = Scanner.AllocError || Io.Cancelable || error{FixtureFileLimit};

    pub fn next(source: *BoundedScanner) NextError!std.json.Token {
        return source.scanner.next();
    }

    pub fn nextAllocMax(source: *BoundedScanner, allocator: Allocator, when: std.json.AllocWhen, maximum: usize) AllocError!std.json.Token {
        if (source.tokens.* == 0) return error.FixtureFileLimit;
        source.tokens.* -= 1;
        if (source.tokens.* % 256 == 0) try source.io.checkCancel();
        const token = try source.scanner.nextAllocMax(allocator, when, maximum);
        switch (token) {
            .array_begin, .object_begin => {
                if (source.depth == max_json_depth) return error.FixtureFileLimit;
                source.depth += 1;
            },
            .array_end, .object_end => source.depth -= 1,
            else => {},
        }
        return token;
    }
};

test {
    _ = @import("recorded_file_conformance.zig");
    _ = @import("recorded_store.zig");
}
